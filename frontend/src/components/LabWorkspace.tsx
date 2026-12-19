"use client";

import dynamic from "next/dynamic";
import {
  AlertTriangle,
  BookOpenCheck,
  Boxes,
  CheckCircle2,
  Download,
  Eye,
  Lightbulb,
  HeartPulse,
  History,
  Loader2,
  Rocket,
  Share2,
  BookmarkPlus,
  ShieldCheck,
  Terminal as TerminalIcon,
  Ticket,
  Trash2,
  XCircle,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";

import { api, type Snapshots } from "@/lib/api";
import type { DeploymentState, HypervisorConnection, LabPayload, VerificationReport } from "@/lib/types";
import { clock, useNow } from "./ExamPanel";
import { AssistPanel } from "./AssistPanel";
import { LabReview } from "./LabReview";
import { ScoreBadge } from "./MyLabs";
import { Panel } from "./Panel";
import { PracticePanel } from "./PracticePanel";
import type { Deliver } from "./StartPage";

const WebTerminal = dynamic(() => import("./WebTerminal"), {
  ssr: false,
  loading: () => <div className="h-80 animate-pulse rounded-lg bg-slate-950" />,
});

const STATUS_STYLE: Record<DeploymentState["status"], string> = {
  pending: "bg-slate-800 text-slate-300",
  provisioning: "bg-amber-900/60 text-amber-200",
  configuring: "bg-amber-900/60 text-amber-200",
  ready: "bg-emerald-900/60 text-emerald-200",
  failed: "bg-rose-900/60 text-rose-200",
  destroying: "bg-amber-900/60 text-amber-200",
  destroyed: "bg-slate-800 text-slate-400",
};

export function LabWorkspace({
  lab,
  onLabChange,
  onDeploy,
  deploying,
  deliver,
  connection,
  onBackToExam,
  aiName,
  mayDeploy,
  mayKeep,
}: {
  lab: LabPayload;
  onLabChange: (lab: LabPayload) => void;
  onDeploy: () => void;
  deploying: boolean;
  deliver?: Deliver;
  connection: HypervisorConnection;
  onBackToExam: () => void;
  /** The AI provider that answers, or null when none is set up. */
  aiName: string | null;
  /** False for learners when only teachers may use the hypervisor, or change the catalog. */
  mayDeploy: boolean;
  mayKeep: boolean;
}) {
  const labId = lab.spec.metadata.lab_id;
  const deployment = lab.deployment;
  const total = lab.spec.hint_count;
  const [busy, setBusy] = useState<"hint" | "verify" | "reconnect" | "keep" | "teardown" | "solution" | "export" | "snap" | null>(null);
  const [snaps, setSnaps] = useState<Snapshots | null>(null);
  const [report, setReport] = useState<VerificationReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const exam = lab.exam;
  const practiceOnly = Boolean(lab.spec.practice_only) || (!mayDeploy && !lab.deployment);  // access policies cannot be deployed
  const now = useNow(Boolean(exam));
  const finished = Boolean(lab.solved_at || lab.solution);
  const [practising, setPractising] = useState(Boolean(lab.exam || lab.spec.practice_only || (lab.started_at && !lab.deployment && !finished)));
  const consoleNodes = deployment ? Object.keys(deployment.console_targets) : [];
  const [node, setNode] = useState<string>("");
  const activeNode = consoleNodes.includes(node) ? node : (consoleNodes.find((n) => deployment?.console_targets[n].startsWith("bigip")) ?? consoleNodes[0]);
  const live = deployment?.status === "ready" && deployment.hypervisor !== "bundle";
  const inFlight = deployment && ["pending", "provisioning", "configuring", "destroying"].includes(deployment.status);

  const run = async (kind: NonNullable<typeof busy>, fn: () => Promise<void>) => {
    setBusy(kind);
    setError(null);
    try {
      await fn();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  };

  const revealHint = () =>
    run("hint", async () => {
      const res = await api.nextHint(labId);
      onLabChange({ ...lab, hints: res.hints });
    });
  const checkFix = () =>
    run("verify", async () => {
      setReport(await api.verify(labId));
      onLabChange({ ...(await api.lab(labId)), notes: lab.notes });
    });
  // Config snapshots while someone works on the lab; drift over time replays them.
  const refreshSnaps = useCallback(() => api.snapshots(labId).then(setSnaps, () => setSnaps(null)), [labId]);
  useEffect(() => {
    if (!live) return;
    const first = setTimeout(refreshSnaps, 0);
    const every = setInterval(refreshSnaps, 60_000);
    return () => { clearTimeout(first); clearInterval(every); };
  }, [live, refreshSnaps]);
  const toggleRecording = () => run("snap", async () => setSnaps(snaps?.recording ? await api.snapshotsStop(labId) : await api.snapshotsStart(labId, 5)));
  const snapNow = () => run("snap", async () => setSnaps(await api.snapshotNow(labId)));
  const openDrift = () =>
    run("snap", async () => {
      const items = snaps?.items ?? [];
      const taken = (n: string) => n.replace(/^(\d{4}-\d{2}-\d{2}T)(\d{2})-(\d{2})-(\d{2}Z)\.conf$/, "$1$2:$3:$4");
      const pair = await Promise.all(items.map(async (s) => ({ name: `${labId}_${s.name}`, text: `# snapshot taken ${taken(s.name)}\n${await api.snapshotText(labId, s.name)}` })));
      deliver?.("drift", { pair });
    });
  // The lab BIG-IP's config and live state go to the health report, and the config is offered to every tab.
  const openInToolkit = () =>
    run("export", async () => {
      const x = await api.bigipConfig(labId);
      const name = `${x.node || "bigip"} (lab ${labId})`;
      deliver?.("health", { text: x.config, name, share: true, pair: [{ name, text: x.config }, ...(x.state.trim() ? [{ name: `tmsh show (lab ${labId})`, text: x.state }] : [])] });
    });
  // Every BIG-IP in the lab goes to the fleet view, each as one box.
  const bigips = Object.values(deployment?.console_targets ?? {}).filter((t) => t.startsWith("bigip:")).length;
  const openFleet = () =>
    run("export", async () => {
      const { boxes } = await api.bigipConfigs(labId);
      const pair = boxes.flatMap((x) => {
        const box = `${x.node || "bigip"} (lab ${labId})`;
        return [{ name: `bigip.conf (from ${box})`, text: x.config }, ...(x.state.trim() ? [{ name: `tmsh show (from ${box})`, text: x.state }] : [])];
      });
      deliver?.("fleet", { pair });
    });
  const [kept, setKept] = useState(false);
  const keepable = (lab.verified ?? "yes") === "yes" && !["template", "saved"].includes(lab.provider);
  const keep = () => run("keep", async () => { await api.keep(labId); setKept(true); });
  const reconnect = () => run("reconnect", async () => onLabChange({ ...(await api.reconnect(labId, connection)), notes: lab.notes }));
  const orphaned = deployment && !lab.connected && deployment.hypervisor !== "bundle" && deployment.status !== "destroyed";
  const teardown = () =>
    run("teardown", async () => {
      onLabChange(await api.teardown(labId));
      setReport(null);
    });
  const revealSolution = () =>
    run("solution", async () => {
      onLabChange(await api.solution(labId));
    });

  return (
    <Panel
      title="Active Lab Workspace"
      icon={<TerminalIcon className="h-4 w-4 text-rose-400" />}
      actions={
        deployment && (
          <span className={`rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider ${STATUS_STYLE[deployment.status]}`}>
            {deployment.hypervisor} · {deployment.status}
          </span>
        )
      }
    >
      <div className="space-y-4">
        <div className="rounded-lg border border-amber-800/50 bg-amber-950/20 p-4">
          <div className="mb-1 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-amber-300">
            <Ticket className="h-4 w-4" /> Problem ticket · {lab.spec.metadata.module} · {lab.spec.metadata.difficulty} · ~{lab.spec.metadata.estimated_minutes} min
          </div>
          <h3 className="text-base font-semibold text-slate-100">{lab.spec.metadata.title}</h3>
          <p className="mt-1 text-sm leading-relaxed text-slate-300">{lab.spec.metadata.symptom_description}</p>
        </div>

        {exam && (
          <p className="flex flex-wrap items-center gap-3 rounded-lg border border-amber-700 bg-amber-950/20 p-3 text-sm text-amber-100">
            <span>Exam: {clock(new Date(exam.ends_at).getTime() - now)} left. {exam.answers} of {exam.answers_max} answers given for this lab.</span>
            <button type="button" onClick={onBackToExam} className="underline underline-offset-2 hover:text-white">Back to the exam</button>
          </p>
        )}
        {lab.score && (
          <p className="flex flex-wrap items-center gap-2 text-sm text-slate-300">
            <ScoreBadge score={lab.score} />
            {lab.score.gave_up ? "The solution was shown before the lab was solved, so it does not score." : `Solved${lab.score.minutes !== null ? ` in ${lab.score.minutes} minutes` : ""}${lab.score.lost.length ? `. ${lab.score.lost.map((l) => `${l.why}: −${l.points}`).join(", ")}` : ", with no help"}.`}
          </p>
        )}
        {lab.notes && lab.notes.length > 0 && (
          <details open={lab.provider === "shared"} className="rounded-lg border border-slate-800 p-3 text-sm text-slate-300"><summary className="cursor-pointer">{lab.provider === "shared" ? "About this shared lab" : "What differs from your own config"}</summary><ul className="mt-2 list-disc space-y-1 pl-5">{lab.notes.map((n) => <li key={n}>{n}</li>)}</ul></details>
        )}
        {orphaned && (
          <p className="flex flex-wrap items-center gap-3 rounded-lg border border-amber-700 bg-amber-950/20 p-3 text-sm text-amber-100">
            <span className="min-w-0 flex-1 basis-72">This lab was deployed before the LabForge server was restarted, and the server does not keep logins. Pick {deployment.hypervisor} and fill in its login on the left, then reconnect to use or tear down the lab.</span>
            <button type="button" onClick={reconnect} disabled={busy !== null} className="rounded-md border border-amber-600 px-3 py-1.5 font-medium hover:bg-amber-900/40 disabled:opacity-50">{busy === "reconnect" ? "Connecting…" : "Reconnect"}</button>
          </p>
        )}

        <div className="flex flex-wrap gap-2">
          {!practiceOnly && <button
            type="button"
            onClick={onDeploy}
            disabled={deploying || Boolean(inFlight) || deployment?.status === "ready"}
            className="flex items-center gap-2 rounded-lg bg-rose-600 px-3 py-2 text-sm font-semibold text-white hover:bg-rose-500 disabled:opacity-50"
          >
            {deploying || inFlight ? <Loader2 className="h-4 w-4 animate-spin" /> : <Rocket className="h-4 w-4" />}
            {deployment?.status === "ready" ? "Deployed" : "Launch Lab"}
          </button>}
          {!practising && (
            <button type="button" onClick={() => setPractising(true)} className="flex items-center gap-2 rounded-lg border border-cyan-700 bg-cyan-950/40 px-3 py-2 text-sm font-medium text-cyan-100 hover:bg-cyan-900/40">
              <BookOpenCheck className="h-4 w-4" aria-hidden /> Practice without deploying
            </button>
          )}
          {!exam && <button
            type="button"
            onClick={revealHint}
            disabled={busy !== null || lab.hints.length >= total}
            className="flex items-center gap-2 rounded-lg border border-amber-700 bg-amber-950/40 px-3 py-2 text-sm font-medium text-amber-100 hover:bg-amber-900/40 disabled:opacity-50"
          >
            {busy === "hint" ? <Loader2 className="h-4 w-4 animate-spin" /> : <Lightbulb className="h-4 w-4" />}
            Reveal Hint ({Math.min(lab.hints.length + 1, total)}/{total})
          </button>}
          {!practiceOnly && <button
            type="button"
            onClick={checkFix}
            disabled={busy !== null || !live}
            title={live ? "Run the verification checks" : "Deploy the lab to a live hypervisor first"}
            className="flex items-center gap-2 rounded-lg border border-emerald-700 bg-emerald-950/40 px-3 py-2 text-sm font-medium text-emerald-100 hover:bg-emerald-900/40 disabled:opacity-50"
          >
            {busy === "verify" ? <Loader2 className="h-4 w-4 animate-spin" /> : <ShieldCheck className="h-4 w-4" />}
            Check My Fix
          </button>}
          {deliver && !practiceOnly && (
            <button
              type="button"
              onClick={openInToolkit}
              disabled={busy !== null || !live}
              title={live ? "Read the lab BIG-IP's config and live state into the toolkit tabs" : "Deploy the lab to a live hypervisor first"}
              className="flex items-center gap-2 rounded-lg border border-cyan-700 bg-cyan-950/40 px-3 py-2 text-sm font-medium text-cyan-100 hover:bg-cyan-900/40 disabled:opacity-50"
            >
              {busy === "export" ? <Loader2 className="h-4 w-4 animate-spin" /> : <HeartPulse className="h-4 w-4" />}
              Open in the toolkit
            </button>
          )}
          {deliver && bigips > 1 && (
            <button
              type="button"
              onClick={openFleet}
              disabled={busy !== null || !live}
              title={live ? `Read all ${bigips} lab BIG-IPs into the fleet view` : "Deploy the lab to a live hypervisor first"}
              className="flex items-center gap-2 rounded-lg border border-cyan-700 bg-cyan-950/40 px-3 py-2 text-sm font-medium text-cyan-100 hover:bg-cyan-900/40 disabled:opacity-50"
            >
              {busy === "export" ? <Loader2 className="h-4 w-4 animate-spin" /> : <Boxes className="h-4 w-4" />}
              Fleet view ({bigips} BIG-IPs)
            </button>
          )}
          {!practiceOnly && <button
            type="button"
            onClick={teardown}
            disabled={busy !== null || !deployment || deployment.status === "destroyed" || !lab.connected}
            className="flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-800/60 px-3 py-2 text-sm font-medium text-slate-200 hover:bg-slate-700 disabled:opacity-50"
          >
            {busy === "teardown" ? <Loader2 className="h-4 w-4 animate-spin" /> : <Trash2 className="h-4 w-4" />}
            Teardown Lab
          </button>}
          {!exam && !practiceOnly && <a
            href={api.bundleUrl(labId)}
            className="flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-800/60 px-3 py-2 text-sm font-medium text-slate-200 hover:bg-slate-700"
          >
            <Download className="h-4 w-4" /> ZIP
          </a>}
          {!exam && <a href={api.shareUrl(labId)} download title="A file a colleague can import under My labs. It does not show the answer." className="flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-800/60 px-3 py-2 text-sm font-medium text-slate-200 hover:bg-slate-700">
            <Share2 className="h-4 w-4" aria-hidden /> Share
          </a>}
          {!exam && keepable && mayKeep && <button type="button" onClick={keep} disabled={busy !== null || kept} title="Add this lab to your own catalog: it can then be built again without AI" className="flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-800/60 px-3 py-2 text-sm font-medium text-slate-200 hover:bg-slate-700 disabled:opacity-60">
            <BookmarkPlus className="h-4 w-4" aria-hidden /> {kept ? "In your catalog" : "Keep in my catalog"}
          </button>}
        </div>

        {practising && <PracticePanel lab={lab} onLabChange={onLabChange} deliver={deliver} />}

        {live && (
          <div className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-800 bg-slate-900/60 p-2 text-sm">
            <History className="h-4 w-4 text-cyan-400" aria-hidden />
            <span className="mr-auto text-slate-300">
              Config snapshots: {snaps ? `${snaps.items.length} saved` : "none yet"}
              {snaps?.recording ? `, recording every ${snaps.interval_minutes} min` : ""}
              {snaps?.last_error ? <span className="text-amber-300"> (last try: {snaps.last_error})</span> : null}
            </span>
            <button type="button" onClick={toggleRecording} disabled={busy !== null} className="rounded-md border border-slate-600 px-2.5 py-1 text-slate-100 hover:bg-slate-800 disabled:opacity-50">
              {snaps?.recording ? "Stop recording" : "Record every 5 min"}
            </button>
            <button type="button" onClick={snapNow} disabled={busy !== null} className="rounded-md border border-slate-600 px-2.5 py-1 text-slate-100 hover:bg-slate-800 disabled:opacity-50">
              Take one now
            </button>
            {deliver && (
              <button type="button" onClick={openDrift} disabled={busy !== null || (snaps?.items.length ?? 0) < 2} title="Needs two snapshots or more" className="rounded-md border border-cyan-700 px-2.5 py-1 text-cyan-100 hover:bg-cyan-900/40 disabled:opacity-50">
                Open in Drift over time
              </button>
            )}
          </div>
        )}
        {error && <p className="rounded-md border border-rose-800 bg-rose-950/40 p-2 text-xs text-rose-200">{error}</p>}

        {lab.hints.length > 0 && (
          <ol className="space-y-2">
            {lab.hints.map((hint, i) => (
              <li key={i} className="rounded-md border border-amber-900/50 bg-slate-950/60 p-3 text-sm text-slate-200">
                <span className="mr-2 text-xs font-semibold text-amber-300">Hint {i + 1}</span>
                {hint}
              </li>
            ))}
          </ol>
        )}

        {report && (
          <div className={`rounded-lg border p-3 ${report.passed ? "border-emerald-700 bg-emerald-950/30" : "border-rose-800 bg-rose-950/30"}`}>
            <p className={`mb-2 text-sm font-semibold ${report.passed ? "text-emerald-200" : "text-rose-200"}`}>
              {report.passed ? "Fixed! Every verification check passes." : "Not fixed yet."}
            </p>
            <ul className="space-y-1">
              {report.results.map((r, i) => (
                <li key={i} className="flex items-start gap-2 text-xs">
                  {r.passed ? <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 text-emerald-400" /> : <XCircle className="mt-0.5 h-3.5 w-3.5 text-rose-400" />}
                  <span className="text-slate-300">
                    {r.description ?? r.type} <span className="font-mono text-slate-400">({r.target})</span> expected{" "}
                    <span className="font-mono">{r.expected_value}</span>, got <span className="font-mono">{r.actual_value}</span>
                  </span>
                </li>
              ))}
            </ul>
          </div>
        )}

        {deployment?.status === "failed" && deployment.error && (
          <div className="flex items-start gap-2 rounded-md border border-rose-800 bg-rose-950/40 p-3 text-xs text-rose-200">
            <AlertTriangle className="h-4 w-4 shrink-0" /> {deployment.error}
          </div>
        )}

        {deployment?.hypervisor === "bundle" && deployment.status === "ready" && (
          <p className="rounded-md border border-cyan-800 bg-cyan-950/30 p-3 text-sm text-cyan-100">
            Bundle ready. Download the ZIP, deploy it with <span className="font-mono">containerlab</span> or Terraform, then run{" "}
            <span className="font-mono">verify.sh</span> to check your fix.
          </p>
        )}

        {live && activeNode && (
          <div>
            <div className="mb-2 flex flex-wrap items-center gap-2">
              <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">Console</span>
              {consoleNodes.map((n) => (
                <button
                  key={n}
                  type="button"
                  onClick={() => setNode(n)}
                  className={`rounded px-2 py-0.5 font-mono text-xs ${n === activeNode ? "bg-rose-600 text-white" : "bg-slate-800 text-slate-300 hover:bg-slate-700"}`}
                >
                  {n}
                </button>
              ))}
            </div>
            <WebTerminal key={activeNode} labId={labId} node={activeNode} />
          </div>
        )}

        {deployment && deployment.log.length > 0 && (
          <details className="rounded-lg border border-slate-800 bg-slate-950/60" open={Boolean(inFlight)}>
            <summary className="cursor-pointer px-3 py-2 text-xs font-semibold uppercase tracking-wider text-slate-400">Deployment log</summary>
            <pre tabIndex={0} aria-label="Deployment log" className="max-h-56 overflow-auto px-3 pb-3 font-mono text-[11px] text-slate-400">{deployment.log.slice(-80).join("\n")}</pre>
          </details>
        )}

        {aiName && !exam && <AssistPanel lab={lab} provider={aiName} onLabChange={(l) => onLabChange({ ...l, notes: lab.notes, attempts: lab.attempts })} />}
        {finished && !exam && <LabReview labId={labId} deliver={deliver} />}

        {!exam && <div className="border-t border-slate-800 pt-3">
          {lab.solution ? (
            <div className="space-y-2 text-sm text-slate-300">
              <p className="font-semibold text-slate-100">Root cause</p>
              <p>{lab.solution.root_cause_explanation}</p>
              <ol className="list-decimal space-y-1 pl-5">
                {lab.solution.remediation_steps.map((s, i) => (
                  <li key={i}>{s}</li>
                ))}
              </ol>
            </div>
          ) : (
            <button
              type="button"
              onClick={revealSolution}
              disabled={busy !== null}
              className="flex items-center gap-2 text-xs text-slate-400 hover:text-slate-300"
            >
              <Eye className="h-3.5 w-3.5" /> Give up and reveal the root cause
            </button>
          )}
        </div>}
      </div>
    </Panel>
  );
}

"use client";

import { AlertTriangle, ChevronRight, ClipboardCopy, Download, GitCompareArrows, Loader2, Play, RotateCcw, Search, Square } from "lucide-react";
import { cloneElement, useCallback, useEffect, useId, useMemo, useRef, useState, type ReactElement } from "react";

import { AccountGate } from "@/components/Account";
import { API_BASE, ApiError, protodiffApi, type Me, type PdCorpus, type PdResult, type PdRunProgress, type PdRunSummary, type PdSeverity, type PdSnapshot, type PdStart, type PdTarget } from "@/lib/api";

/*
 * ProtoDiff in the toolkit: fill in the two targets, pick probes, press Run. The backend sends every probe to
 * both targets at once (a browser cannot open raw sockets or make its own TLS handshakes) and this page
 * shows the answers as they come in. The same report the command-line tool writes can be downloaded.
 */

const SEV: PdSeverity[] = ["BREAKING", "WARN", "INFO", "MATCH", "SKIP"];
const SEV_NAME: Record<PdSeverity, string> = { BREAKING: "Breaking", WARN: "Warn", INFO: "Info", MATCH: "Match", SKIP: "Skipped" };
const BADGE: Record<PdSeverity, string> = {
  BREAKING: "border-rose-700 bg-rose-950 text-rose-200",
  WARN: "border-amber-700 bg-amber-950 text-amber-200",
  INFO: "border-cyan-700 bg-cyan-950 text-cyan-200",
  MATCH: "border-emerald-700 bg-emerald-950 text-emerald-200",
  SKIP: "border-slate-600 bg-slate-800 text-slate-300",
};
const TEXT: Record<PdSeverity, string> = { BREAKING: "text-rose-300", WARN: "text-amber-300", INFO: "text-cyan-300", MATCH: "text-emerald-300", SKIP: "text-slate-300" };
const BAR: Record<PdSeverity, string> = { BREAKING: "bg-rose-500", WARN: "bg-amber-400", INFO: "bg-cyan-400", MATCH: "bg-emerald-400", SKIP: "bg-slate-500" };
const RANK: Record<PdSeverity, number> = { BREAKING: 0, WARN: 1, INFO: 2, MATCH: 3, SKIP: 4 };

const input = "w-full rounded-md border border-slate-600 bg-slate-950 px-3 py-1.5 text-sm text-slate-100 placeholder:text-slate-500 focus-visible:outline-2 focus-visible:outline-cyan-500";
const btn = "inline-flex min-h-9 items-center gap-2 rounded-md border border-slate-600 bg-slate-800 px-3 text-sm text-slate-100 hover:bg-slate-700 focus-visible:outline-2 focus-visible:outline-cyan-400 disabled:cursor-not-allowed disabled:opacity-50";

type Form = {
  aLabel: string; aAddr: string; aTls: string; bLabel: string; bAddr: string; bTls: string; hostHeader: string; sni: string;
  cats: string[]; picked: string[] | null; concurrency: number; rps: number; timeout: number; headerCase: "insensitive" | "strict";
  ignoreHeaders: string; ignoreRegex: string; bodyMasks: string;
};
const BLANK: Form = {
  aLabel: "", aAddr: "", aTls: "", bLabel: "", bAddr: "", bTls: "", hostHeader: "", sni: "", cats: [], picked: null,
  concurrency: 4, rps: 10, timeout: 5, headerCase: "insensitive", ignoreHeaders: "", ignoreRegex: "", bodyMasks: "",
};
// The form is remembered in this browser (addresses only: nothing secret is asked for). The last run too.
const FORM_KEY = "f5lab.protodiff.form", RUN_KEY = "f5lab.protodiff.run";
const store = {
  get<T>(k: string): T | null { try { const v = localStorage.getItem(k); return v ? (JSON.parse(v) as T) : null; } catch { return null; } },
  set(k: string, v: unknown) { try { if (v === null) localStorage.removeItem(k); else localStorage.setItem(k, JSON.stringify(v)); } catch { /* storage is off */ } },
};
const lines = (s: string) => s.split(/[\n,]/).map((x) => x.trim()).filter(Boolean);
const said = (e: unknown) => (e instanceof ApiError ? e.message : e instanceof Error ? e.message : String(e));

export function ProtoDiff() {
  return <AccountGate>{(me) => <Panel me={me} />}</AccountGate>;
}

function Panel({ me }: { me: Me | null }) {
  const [corpus, setCorpus] = useState<PdCorpus | null>(null);
  const [down, setDown] = useState<"" | "old" | string>("");
  const [form, setForm] = useState<Form>(() => ({ ...BLANK, ...(store.get<Form>(FORM_KEY) ?? {}) }));
  const [runs, setRuns] = useState<PdRunSummary[]>([]);
  const [runId, setRunId] = useState<string | null>(null);
  const [run, setRun] = useState<PdRunProgress | null>(null);
  const [results, setResults] = useState<PdResult[]>([]);
  const [error, setError] = useState("");
  const [starting, setStarting] = useState(false);
  const mayRun = me?.may_deploy !== false;
  const seen = useRef(0);
  // Show another run: what was shown goes, and the follow-up below fetches the new one from the start.
  const choose = useCallback((id: string | null) => {
    setResults([]);
    setRun(null);
    setRunId(id);
    store.set(RUN_KEY, id);
  }, []);

  useEffect(() => {
    Promise.all([protodiffApi.corpus(), protodiffApi.runs()]).then(([c, r]) => {
      setCorpus(c);
      setRuns(r);
      const last = store.get<string>(RUN_KEY);
      if (last && r.some((x) => x.id === last)) choose(last);
    }, (e) => setDown(e instanceof ApiError && e.status === 404 ? "old" : said(e) || "no answer"));
  }, [choose]);
  useEffect(() => { store.set(FORM_KEY, form); }, [form]);

  // Follow the run: new results are fetched while it goes on, then once more for the final score.
  useEffect(() => {
    if (!runId) return;
    let alive = true, timer = 0;
    seen.current = 0;
    const tick = async () => {
      try {
        const p = await protodiffApi.progress(runId, seen.current);
        if (!alive) return;
        seen.current += p.results.length;
        if (p.results.length) setResults((r) => [...r, ...p.results]);
        setRun(p);
        if (p.status === "running") timer = window.setTimeout(tick, 600);
        else protodiffApi.runs().then((r) => alive && setRuns(r), () => undefined);
      } catch (e) {
        if (!alive) return;
        if (e instanceof ApiError && e.status === 404) { choose(null); return; }
        setError(said(e));
        timer = window.setTimeout(tick, 2000);
      }
    };
    void tick();
    return () => { alive = false; clearTimeout(timer); };
  }, [runId, choose]);

  const chosen = useMemo(() => {
    if (!corpus) return 0;
    if (form.picked) return form.picked.length;
    return corpus.probes.filter((p) => !form.cats.length || form.cats.includes(p.category)).length;
  }, [corpus, form.cats, form.picked]);

  const start = async () => {
    setError("");
    if (!form.aAddr.trim() || !form.bAddr.trim()) { setError("Give an address for both targets."); return; }
    const body: PdStart = {
      a: { label: form.aLabel.trim(), address: form.aAddr.trim(), tls_address: form.aTls.trim() },
      b: { label: form.bLabel.trim(), address: form.bAddr.trim(), tls_address: form.bTls.trim() },
      host_header: form.hostHeader.trim(), sni: form.sni.trim(), categories: form.picked ? [] : form.cats, probes: form.picked ?? [],
      concurrency: form.concurrency, rps: form.rps, timeout: form.timeout, header_case: form.headerCase,
      ignore_headers: lines(form.ignoreHeaders), ignore_regex: lines(form.ignoreRegex), body_masks: form.bodyMasks.split("\n").map((x) => x.trim()).filter(Boolean),
    };
    setStarting(true);
    try {
      const r = await protodiffApi.start(body);
      setRuns((old) => [r, ...old.filter((x) => x.id !== r.id)]);
      choose(r.id);
    } catch (e) {
      setError(said(e));
    } finally {
      setStarting(false);
    }
  };
  const stop = () => { if (runId) protodiffApi.stop(runId).catch((e) => setError(said(e))); };
  const running = run?.status === "running";
  const set = <K extends keyof Form>(k: K, v: Form[K]) => setForm((f) => ({ ...f, [k]: v }));

  if (down === "old") {
    return (
      <div className="mx-auto flex max-w-xl flex-col gap-3 px-6 py-16 text-slate-300">
        <h1 className="flex items-center gap-2 text-2xl font-bold text-white"><AlertTriangle className="h-6 w-6 text-amber-400" aria-hidden /> Restart the backend for ProtoDiff</h1>
        <p>The backend at <code className="rounded bg-slate-800 px-1.5 py-0.5">{API_BASE}</code> answers, but it was started before ProtoDiff was added, so it does not know the ProtoDiff requests yet.</p>
        <p>Stop it and start it again: <code className="rounded bg-slate-800 px-1.5 py-0.5">./start.sh</code>, <code className="rounded bg-slate-800 px-1.5 py-0.5">docker compose up --build</code>, or your own uvicorn command in <code className="rounded bg-slate-800 px-1.5 py-0.5">backend/</code>. Then reload this tab.</p>
      </div>
    );
  }
  if (down) {
    return (
      <div className="mx-auto flex max-w-xl flex-col gap-3 px-6 py-16 text-slate-300">
        <h1 className="flex items-center gap-2 text-2xl font-bold text-white"><AlertTriangle className="h-6 w-6 text-amber-400" aria-hidden /> ProtoDiff needs the backend</h1>
        <p>The probes are sent from the toolkit&apos;s backend: a browser page cannot open raw connections or make its own TLS handshakes. It could not be reached at <code className="rounded bg-slate-800 px-1.5 py-0.5">{API_BASE}</code>.</p>
        <p className="text-sm text-slate-400">{down}</p>
        <p>Start the toolkit with <code className="rounded bg-slate-800 px-1.5 py-0.5">./start.sh</code> or <code className="rounded bg-slate-800 px-1.5 py-0.5">docker compose up</code>, then reload this tab.</p>
      </div>
    );
  }
  return (
    <div className="grid min-h-full grid-cols-1 bg-slate-950 text-slate-100 lg:grid-cols-[400px_minmax(0,1fr)]">
      <aside className="border-b border-slate-800 bg-slate-900 lg:border-r lg:border-b-0" aria-label="Run setup">
        <div className="space-y-4 p-4 lg:sticky lg:top-0 lg:max-h-[calc(100vh-5rem)] lg:overflow-y-auto">
          <header>
            <h1 className="flex items-center gap-2 text-lg font-bold"><GitCompareArrows className="h-5 w-5 text-cyan-300" aria-hidden /> ProtoDiff</h1>
            <p className="mt-1 text-sm text-slate-400">Send the same RFC edge-case probes to the version you run now and the upgraded one, and see every change in behaviour before the maintenance window.</p>
          </header>
          {corpus?.error && <p role="alert" className="rounded-md border border-rose-800 bg-rose-950 px-3 py-2 text-sm text-rose-200">{corpus.error}</p>}
          {corpus?.in_container && <p role="note" className="rounded-md border border-sky-800 bg-sky-950 px-3 py-2 text-sm text-sky-200">The backend runs in a container, so 127.0.0.1 is the container itself. For a system on this computer use host.docker.internal; others by their address.</p>}
          {!mayRun && <p role="note" className="rounded-md border border-amber-800 bg-amber-950 px-3 py-2 text-sm text-amber-200">Only a teacher can start runs on this server. You can look at the runs here.</p>}
          <TargetFields side="A" hint="before: the version you run now" label={form.aLabel} addr={form.aAddr} tls={form.aTls} onLabel={(v) => set("aLabel", v)} onAddr={(v) => set("aAddr", v)} onTls={(v) => set("aTls", v)} />
          <TargetFields side="B" hint="after: the upgraded version" label={form.bLabel} addr={form.bAddr} tls={form.bTls} onLabel={(v) => set("bLabel", v)} onAddr={(v) => set("bAddr", v)} onTls={(v) => set("bTls", v)} />
          <div className="grid grid-cols-2 gap-2">
            <Field label="Host header" help="Sent to both. Empty: each target's address."><input className={input} value={form.hostHeader} maxLength={255} placeholder="shop.example.net" onChange={(e) => set("hostHeader", e.target.value)} /></Field>
            <Field label="TLS server name (SNI)" help="Empty: the host header's name."><input className={input} value={form.sni} maxLength={255} placeholder="shop.example.net" onChange={(e) => set("sni", e.target.value)} /></Field>
          </div>
          {corpus && <ProbePicker corpus={corpus} form={form} set={set} chosen={chosen} />}
          <details className="rounded-lg border border-slate-800 bg-slate-950/50 p-3">
            <summary className="cursor-pointer text-sm font-medium text-slate-200">Load and noise</summary>
            <div className="mt-3 grid grid-cols-3 gap-2">
              <Field label="In flight"><input className={input} type="number" min={1} max={corpus?.limits?.concurrency ?? 16} value={form.concurrency} onChange={(e) => set("concurrency", Math.max(1, Math.min(16, +e.target.value || 1)))} /></Field>
              <Field label="Conn./second"><input className={input} type="number" min={0} max={corpus?.limits?.rps ?? 100} value={form.rps} onChange={(e) => set("rps", Math.max(0, Math.min(100, +e.target.value || 0)))} /></Field>
              <Field label="Timeout (s)"><input className={input} type="number" min={1} max={corpus?.limits?.timeout ?? 15} value={form.timeout} onChange={(e) => set("timeout", Math.max(1, Math.min(15, +e.target.value || 1)))} /></Field>
            </div>
            <p className="mt-1 text-xs text-slate-400">Each probe opens one connection to A and one to B. 0 connections a second means no limit.</p>
            <div className="mt-3 space-y-2">
              <Field label="Header names">
                <select className={input} value={form.headerCase} onChange={(e) => set("headerCase", e.target.value as Form["headerCase"])}>
                  <option value="insensitive">Compared without case</option>
                  <option value="strict">Compared exactly (report casing changes)</option>
                </select>
              </Field>
              <Field label="Also ignore these headers" help="Date, ETag, request ids, CF-Ray and cookie values are ignored already."><input className={input} value={form.ignoreHeaders} placeholder="X-Edge-Node, X-Cache-Key" onChange={(e) => set("ignoreHeaders", e.target.value)} /></Field>
              <Field label="Ignore headers matching (regex)"><input className={input} value={form.ignoreRegex} placeholder="x-trace-.*" onChange={(e) => set("ignoreRegex", e.target.value)} /></Field>
              <Field label="Mask in bodies (one regex a line)"><textarea className={`${input} h-16 font-mono`} value={form.bodyMasks} placeholder={'"ts":\\s*\\d+'} onChange={(e) => set("bodyMasks", e.target.value)} /></Field>
            </div>
          </details>
          {error && <p role="alert" className="rounded-md border border-rose-800 bg-rose-950 px-3 py-2 text-sm text-rose-200">{error}</p>}
          <div className="flex gap-2">
            {running ? (
              <button type="button" className={`${btn} flex-1 justify-center border-rose-700 bg-rose-900 hover:bg-rose-800`} onClick={stop} disabled={!mayRun}><Square className="h-4 w-4" aria-hidden /> Stop the run</button>
            ) : (
              <button type="button" className={`${btn} flex-1 justify-center border-cyan-600 bg-cyan-700 font-semibold text-white hover:bg-cyan-600`} onClick={() => void start()} disabled={!mayRun || starting || !chosen}>
                {starting ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : <Play className="h-4 w-4" aria-hidden />} {starting ? "Checking the targets…" : `Run ${chosen} probes`}
              </button>
            )}
            <button type="button" className={btn} title="Clear the form" aria-label="Clear the form" onClick={() => setForm(BLANK)} disabled={running}><RotateCcw className="h-4 w-4" aria-hidden /></button>
          </div>
          <p className="text-xs text-slate-400">Every probe is one small, harmless request: no exploits, no floods. Run it against systems you are responsible for.</p>
          {runs.length > 0 && (
            <section aria-labelledby="pd-runs">
              <h2 id="pd-runs" className="mb-1 text-sm font-semibold text-slate-200">Runs on this server</h2>
              <ul className="space-y-1">
                {runs.map((r) => (
                  <li key={r.id}>
                    <button type="button" aria-current={r.id === runId ? "true" : undefined} onClick={() => choose(r.id)} className={`w-full rounded-md border px-2.5 py-1.5 text-left text-sm hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-cyan-400 ${r.id === runId ? "border-cyan-700 bg-slate-800" : "border-slate-800"}`}>
                      <span className="block truncate text-slate-100">{r.label_a} → {r.label_b}</span>
                      <span className="text-xs text-slate-400">{r.created.replace("T", " ").slice(0, 16)} · {r.status === "running" ? `${r.done}/${r.total} running` : r.status === "done" ? `risk ${r.risk_score}/100, ${r.counts.BREAKING} breaking` : r.status}{me?.role === "teacher" && r.owner ? ` · ${r.owner}` : ""}</span>
                    </button>
                  </li>
                ))}
              </ul>
              <p className="mt-1 text-xs text-slate-400">Runs are kept until the backend restarts. Download a report to keep it.</p>
            </section>
          )}
        </div>
      </aside>
      <main className="min-w-0 p-4" aria-label="Results">
        {run ? <Results run={run} results={results} onError={setError} /> : <Empty loading={!!runId} />}
      </main>
    </div>
  );
}

function Field({ label, help, children }: { label: string; help?: string; children: ReactElement<{ id?: string; "aria-describedby"?: string }> }) {
  // The label names the field; the help is its description, not part of its name.
  const id = useId(), helpId = `${id}-help`;
  return (
    <div className="text-xs">
      <label htmlFor={id} className="block font-medium text-slate-300">{label}</label>
      <div className="mt-1">{cloneElement(children, { id, "aria-describedby": help ? helpId : undefined })}</div>
      {help && <p id={helpId} className="mt-0.5 text-slate-400">{help}</p>}
    </div>
  );
}

function TargetFields(p: { side: "A" | "B"; hint: string; label: string; addr: string; tls: string; onLabel: (v: string) => void; onAddr: (v: string) => void; onTls: (v: string) => void }) {
  const color = p.side === "A" ? "border-l-sky-400" : "border-l-violet-400";
  return (
    <fieldset className={`space-y-2 rounded-lg border border-l-4 border-slate-800 ${color} bg-slate-950/50 p-3`}>
      <legend className="px-1 text-sm font-semibold text-slate-100">Target {p.side} <span className="font-normal text-slate-400">· {p.hint}</span></legend>
      <Field label="Name for the report"><input className={input} value={p.label} maxLength={80} placeholder={p.side === "A" ? "BIG-IP 17.1.1" : "BIG-IP 17.5.0"} onChange={(e) => p.onLabel(e.target.value)} /></Field>
      <Field label="Address" help="host:port, http://host:port or https://host:port"><input className={`${input} font-mono`} value={p.addr} required placeholder={p.side === "A" ? "10.1.10.20:80" : "10.1.20.20:80"} onChange={(e) => p.onAddr(e.target.value)} /></Field>
      <Field label="TLS address (optional)" help="For the TLS probes. An https:// address is used for them already."><input className={`${input} font-mono`} value={p.tls} placeholder={p.side === "A" ? "10.1.10.20:443" : "10.1.20.20:443"} onChange={(e) => p.onTls(e.target.value)} /></Field>
    </fieldset>
  );
}

function ProbePicker({ corpus, form, set, chosen }: { corpus: PdCorpus; form: Form; set: <K extends keyof Form>(k: K, v: Form[K]) => void; chosen: number }) {
  const [q, setQ] = useState("");
  const cats = Object.entries(corpus.categories);
  const all = form.cats.length === 0;
  const picked = form.picked ? new Set(form.picked) : null;
  const toggleCat = (k: string) => {
    const now = all ? cats.map(([c]) => c) : form.cats;
    const next = now.includes(k) ? now.filter((c) => c !== k) : [...now, k];
    set("cats", next.length === cats.length || next.length === 0 ? [] : next);
    set("picked", null);
  };
  const shown = corpus.probes.filter((p) => !q || `${p.id} ${p.title} ${p.rfc_ref}`.toLowerCase().includes(q.toLowerCase()));
  const toggle = (id: string) => {
    const base = picked ?? new Set(corpus.probes.filter((p) => all || form.cats.includes(p.category)).map((p) => p.id));
    if (base.has(id)) base.delete(id); else base.add(id);
    set("picked", [...base]);
  };
  return (
    <fieldset className="rounded-lg border border-slate-800 bg-slate-950/50 p-3">
      <legend className="px-1 text-sm font-semibold text-slate-100">Probes <span className="font-normal text-slate-400">· {chosen} of {corpus.probes.length}</span></legend>
      <div className="grid grid-cols-2 gap-1.5">
        {cats.map(([k, label]) => (
          <label key={k} className="flex items-center gap-2 rounded-md px-1 py-0.5 text-sm text-slate-200">
            <input type="checkbox" className="h-4 w-4 accent-cyan-500" checked={!picked && (all || form.cats.includes(k))} onChange={() => toggleCat(k)} />
            {label} <span className="text-xs text-slate-400">{corpus.probes.filter((p) => p.category === k).length}</span>
          </label>
        ))}
      </div>
      <details className="mt-2">
        <summary className="cursor-pointer text-xs text-cyan-300 hover:text-cyan-100">{picked ? `${picked.size} probes picked one by one` : "Pick probes one by one"}</summary>
        <div className="mt-2 space-y-2">
          <div className="flex gap-2">
            <label className="relative flex-1"><span className="sr-only">Find a probe</span><Search className="pointer-events-none absolute top-2 left-2 h-4 w-4 text-slate-500" aria-hidden /><input className={`${input} pl-8`} value={q} placeholder="id, title or RFC" onChange={(e) => setQ(e.target.value)} /></label>
            {picked && <button type="button" className={btn} onClick={() => set("picked", null)}>Use categories</button>}
          </div>
          <ul className="max-h-64 space-y-0.5 overflow-y-auto pr-1">
            {shown.map((p) => (
              <li key={p.id}>
                <label className="flex items-start gap-2 rounded px-1 py-1 text-sm hover:bg-slate-800">
                  <input type="checkbox" className="mt-0.5 h-4 w-4 accent-cyan-500" checked={picked ? picked.has(p.id) : all || form.cats.includes(p.category)} onChange={() => toggle(p.id)} />
                  <span className="min-w-0"><span className="block font-mono text-xs text-slate-100">{p.id}</span><span className="block text-xs text-slate-400">{p.title} · {p.rfc_ref}</span></span>
                </label>
              </li>
            ))}
          </ul>
        </div>
      </details>
    </fieldset>
  );
}

function Empty({ loading }: { loading: boolean }) {
  if (loading) return <p className="flex items-center gap-2 text-sm text-slate-300"><Loader2 className="h-4 w-4 animate-spin" aria-hidden /> Loading the run…</p>;
  return (
    <div className="mx-auto max-w-2xl space-y-3 py-10 text-slate-300">
      <h2 className="text-xl font-semibold text-white">Compare two versions before you upgrade</h2>
      <ol className="list-decimal space-y-1.5 pl-5">
        <li>Target A is the version in production now, Target B the upgraded one, for example a staging unit. Point both at the same virtual server or route.</li>
        <li>Pick the probes: HTTP framing, path normalization, methods and connections, TLS and ALPN.</li>
        <li>Run. Every probe goes to both at the same moment, and the matrix fills in as the answers come back.</li>
      </ol>
      <p className="text-sm text-slate-400">Each difference is rated: Match, Info (cosmetic, such as the Server banner), Warn (drift to review) or Breaking (one side serves where the other refuses, a lost answer, a failed handshake, HTTP/2 lost). Download the result as an HTML report for the change ticket.</p>
    </div>
  );
}

const describe = (s: PdSnapshot) => {
  if (s.outcome === "skipped") return "skipped";
  const p: string[] = [];
  if (s.tls_version || s.tls_alert) { p.push(s.tls_version ?? `alert ${s.tls_alert}`); if (s.alpn) p.push(s.alpn); }
  const f = s.responses.find((m) => m.status_code >= 200) ?? s.responses[s.responses.length - 1];
  if (f) p.push(`${f.status_code} ${f.reason_phrase}`.trim());
  else if (s.outcome !== "response" && !s.tls_alert) p.push(s.outcome);
  p.push(`${Math.round(s.latency_ms)} ms`);
  return p.join(" · ");
};
const where = (t: PdTarget) => `${t.tls ? "https" : "http"}://${t.host}:${t.port}${t.tls_host ? ` · TLS ${t.tls_host}:${t.tls_port}` : ""}`;

function Results({ run, results, onError }: { run: PdRunProgress; results: PdResult[]; onError: (m: string) => void }) {
  const [on, setOn] = useState<Set<PdSeverity>>(new Set(SEV));
  const [cat, setCat] = useState("");
  const [q, setQ] = useState("");
  const [open, setOpen] = useState<Set<string>>(new Set());
  const [note, setNote] = useState("");
  const counts = run.counts;
  const categories = useMemo(() => [...new Set(results.map((r) => r.probe.category))], [results]);
  const list = useMemo(
    () => results
      .filter((r) => on.has(r.severity) && (!cat || r.probe.category === cat) && (!q || [r.probe.id, r.probe.title, r.probe.rfc_ref, r.summary, ...r.diffs.map((d) => d.field)].join(" ").toLowerCase().includes(q.toLowerCase())))
      .sort((a, b) => RANK[a.severity] - RANK[b.severity] || a.probe.id.localeCompare(b.probe.id)),
    [results, on, cat, q],
  );
  const flip = (id: string) => setOpen((o) => { const n = new Set(o); if (n.has(id)) n.delete(id); else n.add(id); return n; });
  const copyMd = useCallback(async () => {
    try { await navigator.clipboard.writeText(await protodiffApi.markdown(run.id)); setNote("CAB summary copied as Markdown."); } catch (e) { onError(said(e)); }
    setTimeout(() => setNote(""), 3000);
  }, [run.id, onError]);
  const dl = (fmt: "html" | "json" | "md") => { protodiffApi.download(run.id, fmt, `protodiff-${run.label_a}-vs-${run.label_b}`).catch((e) => onError(said(e))); };
  const finished = run.status !== "running";
  const score = run.report?.risk_score ?? run.risk_score;
  const rc = score === null || score === undefined ? "text-slate-300" : score >= 60 ? "text-rose-300" : score >= 30 ? "text-orange-300" : score >= 10 ? "text-amber-300" : "text-emerald-300";
  const pct = run.total ? Math.round((100 * run.done) / run.total) : 0;
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold text-white">{run.label_a} <span className="text-slate-400">→</span> {run.label_b}</h2>
          <p className="mt-0.5 font-mono text-xs text-slate-400">A {where(run.targets.a)}  ·  B {where(run.targets.b)}</p>
        </div>
        {finished && run.status !== "failed" && (
          <div className="flex flex-wrap gap-2">
            <button type="button" className={`${btn} border-cyan-600 bg-cyan-800`} onClick={() => dl("html")}><Download className="h-4 w-4" aria-hidden /> Report (.html)</button>
            <button type="button" className={btn} onClick={() => void copyMd()}><ClipboardCopy className="h-4 w-4" aria-hidden /> Copy CAB summary</button>
            <button type="button" className={btn} onClick={() => dl("md")}>Markdown</button>
            <button type="button" className={btn} onClick={() => dl("json")}>JSON</button>
          </div>
        )}
      </div>
      <p role="status" aria-live="polite" className="sr-only">{finished ? `Run ${run.status}: ${run.done} of ${run.total} probes` : ""}</p>
      <p role="status" aria-live="polite" className="text-sm text-emerald-300 empty:hidden">{note}</p>
      {run.status === "failed" && <p role="alert" className="rounded-md border border-rose-800 bg-rose-950 px-3 py-2 text-sm text-rose-200">The run failed: {run.error}</p>}
      {run.status === "stopped" && <p className="rounded-md border border-amber-800 bg-amber-950 px-3 py-2 text-sm text-amber-200">Stopped after {run.done} of {run.total} probes. The score is for those only.</p>}
      {!finished && (
        <div>
          <div className="flex justify-between text-sm text-slate-300"><span className="flex items-center gap-2"><Loader2 className="h-4 w-4 animate-spin" aria-hidden /> Probing both targets</span><span>{run.done} / {run.total}</span></div>
          <div className="mt-1 h-2 overflow-hidden rounded bg-slate-800" role="progressbar" aria-label="Probes done" aria-valuemin={0} aria-valuemax={run.total} aria-valuenow={run.done}><div className="h-full bg-cyan-500 transition-[width]" style={{ width: `${pct}%` }} /></div>
        </div>
      )}
      <section className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6" aria-label="Summary">
        <div className="col-span-2 rounded-xl border border-slate-700 bg-slate-900 p-3 sm:col-span-1">
          <p className="text-xs tracking-wide text-slate-400 uppercase">Upgrade risk</p>
          <p className={`text-3xl font-bold ${rc}`}>{score === null || score === undefined ? "…" : `${score}/100`}</p>
          <p className={`text-sm font-semibold ${rc}`}>{run.report?.risk_label ?? (finished ? "" : "after the run")}</p>
        </div>
        {SEV.filter((s) => s !== "SKIP" || counts.SKIP).map((s) => (
          <div key={s} className="rounded-xl border border-slate-700 bg-slate-900 p-3">
            <p className="text-xs tracking-wide text-slate-400 uppercase">{SEV_NAME[s]}</p>
            <p className={`text-3xl font-bold ${TEXT[s]}`}>{counts[s] ?? 0}</p>
          </div>
        ))}
      </section>
      <div className="sticky top-0 z-10 -mx-1 flex flex-wrap items-center gap-2 bg-slate-950 px-1 py-2" role="search">
        {SEV.filter((s) => s !== "SKIP" || counts.SKIP).map((s) => (
          <button key={s} type="button" aria-pressed={on.has(s)} onClick={() => setOn((o) => { const n = new Set(o); if (n.has(s)) n.delete(s); else n.add(s); return n; })} className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs ${on.has(s) ? "border-slate-500 bg-slate-800 text-slate-100" : "border-slate-800 text-slate-400"}`}>
            <span className={`h-2 w-2 rounded-full ${BAR[s]}`} aria-hidden /> {SEV_NAME[s]} ({counts[s] ?? 0})
          </button>
        ))}
        <label><span className="sr-only">Category</span>
          <select className="rounded-md border border-slate-600 bg-slate-950 px-2 py-1 text-sm" value={cat} onChange={(e) => setCat(e.target.value)}>
            <option value="">All categories</option>
            {categories.map((c) => <option key={c} value={c}>{CAT[c] ?? c}</option>)}
          </select>
        </label>
        <label className="relative min-w-48 flex-1"><span className="sr-only">Search the results</span><Search className="pointer-events-none absolute top-1.5 left-2 h-4 w-4 text-slate-500" aria-hidden /><input className="w-full rounded-md border border-slate-600 bg-slate-950 py-1 pr-2 pl-8 text-sm" value={q} placeholder="probe, RFC or difference" onChange={(e) => setQ(e.target.value)} /></label>
        <span className="text-xs text-slate-400">{list.length} of {results.length} shown</span>
      </div>
      <div className="overflow-x-auto rounded-xl border border-slate-800">
        <table className="w-full text-sm">
          <thead className="bg-slate-900 text-left text-xs tracking-wide text-slate-400 uppercase">
            <tr><th scope="col" className="px-3 py-2">Severity</th><th scope="col" className="px-3 py-2">Probe</th><th scope="col" className="hidden px-3 py-2 md:table-cell">Category</th><th scope="col" className="px-3 py-2">Target A</th><th scope="col" className="px-3 py-2">Target B</th><th scope="col" className="px-3 py-2">Difference</th></tr>
          </thead>
          <tbody>
            {list.map((r) => {
              const isOpen = open.has(r.probe.id);
              return (
                <ResultRow key={r.probe.id} r={r} isOpen={isOpen} onFlip={() => flip(r.probe.id)} labelA={run.label_a} labelB={run.label_b} />
              );
            })}
          </tbody>
        </table>
        {!list.length && <p className="p-6 text-center text-sm text-slate-400">{results.length ? "No probe matches these filters." : "Waiting for the first answers…"}</p>}
      </div>
    </div>
  );
}

const CAT: Record<string, string> = { http_framing: "HTTP Framing", routing: "Routing", methods: "Methods", tls: "TLS" };

function ResultRow({ r, isOpen, onFlip, labelA, labelB }: { r: PdResult; isOpen: boolean; onFlip: () => void; labelA: string; labelB: string }) {
  return (
    <>
      <tr className={`cursor-pointer border-t border-slate-800 align-top hover:bg-slate-900 ${isOpen ? "bg-slate-900" : ""}`} onClick={onFlip}>
        <td className="px-3 py-2"><span className={`inline-block rounded border px-2 py-0.5 text-[11px] font-bold tracking-wide ${BADGE[r.severity]}`}>{r.severity}</span></td>
        <td className="px-3 py-2">
          <button type="button" aria-expanded={isOpen} onClick={(e) => { e.stopPropagation(); onFlip(); }} className="flex items-start gap-1 text-left font-mono text-slate-100 focus-visible:outline-2 focus-visible:outline-cyan-400">
            <ChevronRight className={`mt-0.5 h-4 w-4 shrink-0 text-slate-400 transition-transform ${isOpen ? "rotate-90" : ""}`} aria-hidden />{r.probe.id}
          </button>
          <span className="block pl-5 text-xs text-slate-400">{r.probe.title}</span>
        </td>
        <td className="hidden px-3 py-2 text-slate-300 md:table-cell">{CAT[r.probe.category] ?? r.probe.category}<span className="block text-xs text-slate-400">{r.probe.rfc_ref}</span></td>
        <td className="px-3 py-2 font-mono text-xs text-slate-200">{describe(r.a)}</td>
        <td className="px-3 py-2 font-mono text-xs text-slate-200">{describe(r.b)}</td>
        <td className="px-3 py-2 text-slate-200">{r.summary}</td>
      </tr>
      {isOpen && (
        <tr className="bg-slate-950">
          <td colSpan={6} className="px-3 py-3">
            <Detail r={r} labelA={labelA} labelB={labelB} />
          </td>
        </tr>
      )}
    </>
  );
}

function Pane({ title, extra, lines, side }: { title: string; extra?: string; lines: [string, boolean][]; side: "a" | "b" | "" }) {
  const mark = side === "a" ? "border-l-rose-400 bg-rose-950/40" : "border-l-emerald-400 bg-emerald-950/40";
  return (
    <div className="min-w-0 overflow-hidden rounded-lg border border-slate-800">
      <h4 className="flex justify-between gap-2 border-b border-slate-800 bg-slate-900 px-3 py-1.5 text-xs tracking-wide text-slate-400 uppercase"><span>{title}</span>{extra && <span className="normal-case">{extra}</span>}</h4>
      <pre className="max-h-96 overflow-auto px-2 py-2 font-mono text-xs leading-relaxed break-all whitespace-pre-wrap text-slate-200">
        {lines.map(([t, d], i) => <span key={i} className={`block border-l-[3px] px-1.5 ${d && side ? mark : "border-l-transparent"}`}>{t || " "}</span>)}
      </pre>
    </div>
  );
}

function Detail({ r, labelA, labelB }: { r: PdResult; labelA: string; labelB: string }) {
  return (
    <div className="grid gap-3 lg:grid-cols-2">
      <div className="lg:col-span-2">
        <p className="font-medium text-slate-100">{r.probe.title}</p>
        <p className="text-xs text-slate-400">{r.probe.rfc_ref} · risk weight {r.probe.risk_weight} · compares {r.probe.compare_fields.join(", ")}</p>
        {r.probe.notes && <p className="mt-1 text-sm text-slate-300">{r.probe.notes}</p>}
      </div>
      {r.diffs.length > 0 && (
        <div className="overflow-x-auto rounded-lg border border-slate-800 lg:col-span-2">
          <table className="w-full text-xs">
            <thead className="bg-slate-900 text-left text-slate-400"><tr><th scope="col" className="px-2 py-1.5">Field</th><th scope="col" className="px-2 py-1.5">Target A</th><th scope="col" className="px-2 py-1.5">Target B</th><th scope="col" className="px-2 py-1.5">Severity</th><th scope="col" className="px-2 py-1.5">What changed</th></tr></thead>
            <tbody>
              {r.diffs.map((d, i) => (
                <tr key={i} className="border-t border-slate-800 align-top">
                  <td className="px-2 py-1.5 font-mono text-slate-200">{d.field}</td>
                  <td className="px-2 py-1.5 font-mono break-all text-slate-300">{d.a}</td>
                  <td className="px-2 py-1.5 font-mono break-all text-slate-300">{d.b}</td>
                  <td className="px-2 py-1.5"><span className={`inline-block rounded border px-1.5 text-[10px] font-bold ${BADGE[d.severity]}`}>{d.severity}</span></td>
                  <td className="px-2 py-1.5 text-slate-200">{d.note}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <div className="lg:col-span-2"><Pane title="Probe sent (␍ = CR, ␊ = LF)" lines={r.sent.split("\n").map((l) => [l, false] as [string, boolean])} side="" /></div>
      <Pane title={`Target A · ${labelA}`} extra={describe(r.a)} lines={r.lines_a} side="a" />
      <Pane title={`Target B · ${labelB}`} extra={describe(r.b)} lines={r.lines_b} side="b" />
      {(r.a.raw_response || r.b.raw_response) && (
        <details className="lg:col-span-2">
          <summary className="cursor-pointer text-xs text-slate-400 hover:text-slate-200">Exact bytes received from each target</summary>
          <div className="mt-2 grid gap-3 lg:grid-cols-2">
            <Pane title="Target A, raw" extra={`${r.a.bytes_received} bytes`} lines={(r.a.raw_response || "(nothing)").split("\n").map((l) => [l, false] as [string, boolean])} side="" />
            <Pane title="Target B, raw" extra={`${r.b.bytes_received} bytes`} lines={(r.b.raw_response || "(nothing)").split("\n").map((l) => [l, false] as [string, boolean])} side="" />
          </div>
        </details>
      )}
    </div>
  );
}

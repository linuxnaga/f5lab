"use client";

import { Activity, Gauge, Milestone, Swords, Unplug, Bomb, Handshake, ShieldAlert, SlidersHorizontal, NotebookPen, TestTubeDiagonal, Timer, ArrowRight, Clapperboard, GraduationCap, GitCompareArrows, LockKeyhole, SearchCode, Shuffle, Split, MessageCircleQuestion, Boxes, FileJson, BrickWall, Braces, CircleArrowUp, ClipboardCheck, ClipboardList, History, Radar, Combine, Eraser, Route, Wrench, ClipboardPaste, FileBadge, FileCode, FileUp, HeartPulse, FileWarning, FlaskConical, GitCompare, Globe, Lock, Network, ScrollText, ServerCog, ServerCrash, ShieldCheck, Waypoints, Workflow } from "lucide-react";
import Link from "next/link";
import { useRef, useState, type DragEvent } from "react";

import { unpack } from "@/lib/archive";
import { DEMO, REPO } from "@/lib/site";
import { ARCHIVE, OTHER_ARCHIVE, groupFiles, toolLabel, type Group, type InFile } from "@/lib/detect";

export type Deliver = (tool: string, payload: { text?: string; name?: string; share?: boolean; pair?: InFile[] }) => void;

const CARDS = [
  { href: "/health", Icon: HeartPulse, title: "Health report", reads: "a whole config, or a UCS / qkview", text: "Every check (LTM, network, firewall, DNS, SSL, iRules, WAF) in one report, worst problems first, ready to print." },
  { href: "/fleet", Icon: Boxes, title: "Fleet view", reads: "the UCS or qkview files of many BIG-IPs", text: "One row per box: version, health, next certificate, HA. Across them: HA pairs checked, VIP clashes, certificates renewed on one box only." },
  { href: "/search", Icon: SearchCode, title: "Fleet search", reads: "the UCS or qkview files of many BIG-IPs", text: "Find an address, name or certificate on every box, the virtual servers and DNS names behind it, and what stops if it goes away." },
  { href: "/ltm", Icon: Network, title: "LTM viewer", reads: "bigip.conf, bigip_base.conf", text: "Map virtual servers, pools and nodes, about 100 checks, and a connection tracer." },
  { href: "/gtm", Icon: Globe, title: "GTM viewer", reads: "bigip_gtm.conf", text: "Map wide IPs to data centers, find what can never answer, and resolve names step by step." },
  { href: "/net", Icon: Waypoints, title: "Network view", reads: "bigip_base.conf", text: "VLANs, trunks, self IPs and routes as a map, a route lookup, and checks for overlaps, unreachable gateways and missing floating addresses." },
  { href: "/afm", Icon: BrickWall, title: "Firewall (AFM)", reads: "bigip.conf with security firewall", text: "Policies and lists in order, rules that can never match, admin ports open to anyone, and a flow test through every context." },
  { href: "/path", Icon: Route, title: "Path tracer", reads: "bigip.conf with bigip_base.conf", text: "One connection end to end: way in, firewall, virtual server, member, SNAT and the reply, with the return-path problems that break it." },
  { href: "/ha", Icon: Combine, title: "HA pair check", reads: "both units' configs, or two UCS", text: "Device trust, sync and failover addresses, port lockdown, floating and local self IPs, VLANs and whether the pair is in sync." },
  { href: "/pcap", Icon: Activity, title: "Packet capture", reads: "pcap or pcapng from tcpdump", text: "Pairs the client and server side of each connection and finds resets with their cause, losses, silent servers and failed TLS handshakes." },
  { href: "/blast", Icon: Bomb, title: "BlastBoard", reads: "curl -v, tmsh, kubectl, traceroute, netstat", text: "A whiteboard for a P1: every output you paste adds nodes and colours to one dependency graph, with the line behind each colour, root cause candidates and a report." },
  { href: "/waf-tuner", Icon: SlidersHorizontal, title: "WAF Tuner", reads: "ASM / Advanced WAF log lines", text: "Violations grouped into likely false positives and attacks, with the reasons, and the narrowest exception for each false positive." },
  { href: "/postmortem", Icon: NotebookPen, title: "PostmortemForge", reads: "logs, chat, a BlastBoard or CutoverPilot file", text: "A first draft of the postmortem from the evidence: impact, timeline and cause, each with the line that supports it, and a list of what is still missing." },
  { href: "/replay", Icon: Clapperboard, title: "ChronoPacket", reads: "packets, logs and configs from one incident", text: "Time travel through an incident: one playhead over packets, decision logs and the config in force, with the line behind each event. Exports a playable HTML file." },
  { href: "/lesson", Icon: GraduationCap, title: "TraceLesson", reads: "tshark JSON, curl -v or a capture", text: "Turn a trace into an interactive lesson: an animated sequence diagram, notes on any step, and checkpoints where learners find the cause. Exports one HTML file." },
  { href: "/dojo", Icon: Swords, title: "PacketDojo", reads: "nothing, just play", text: "Three short traces a day: find the cause and the packet that proves it. Hints, scores, a streak, and practice that gets harder as you do." },
  { href: "/report", Icon: ClipboardList, title: "Handover report", reads: "bigip.conf, a UCS or qkview", text: "One document with applications, network, certificates, findings and upgrade notes, to print as PDF or send." },
  { href: "/dns", Icon: Radar, title: "DNS end to end", reads: "bigip_gtm.conf and the BIG-IPs behind it", text: "Resolve a name the way BIG-IP DNS would, then follow each answer to the LTM virtual server and pool behind it, with live state." },
  { href: "/drift", Icon: History, title: "Drift over time", reads: "several configs or UCS files", text: "Put snapshots in date order and see what changed at each step, which issues it brought, and each object's history." },
  { href: "/review", Icon: ClipboardCheck, title: "Change review", reads: "bigip.conf and your tmsh commands", text: "What a planned change touches, how risky it is, a checklist, and a script to undo it. Nothing is run." },
  { href: "/failurelab", Icon: Unplug, title: "FailureLab", reads: "bigip.conf of one or more boxes, bigip_gtm.conf", text: "Take out a server, a box or a data center and see which applications stop, which fail in part, and where the load goes. Lists the weak points too." },
  { href: "/cutover", Icon: Timer, title: "CutoverPilot", reads: "your steps, or tmsh commands", text: "A maintenance window with checks and a way back for each step. Paste the output and it says go, no-go or roll back, and when it is too late to turn around." },
  { href: "/cipherlab", Icon: Handshake, title: "CipherLab", reads: "bigip.conf with client SSL profiles", text: "Drop a TLS version or cipher and see which of 41 clients can no longer connect, before you change the profile." },
  { href: "/ruletwin", Icon: TestTubeDiagonal, title: "RuleTwin", reads: "an iRule, or bigip.conf", text: "Run an iRule on requests you make up, step through it line by line with every variable, and keep tests for it." },
  { href: "/ask", Icon: MessageCircleQuestion, title: "Ask about a config", reads: "bigip.conf, and needs the backend", text: "Ask an AI in plain words. Names, addresses and secrets are replaced first, and you see what is sent. Off by default." },
  { href: "/upgrade", Icon: CircleArrowUp, title: "Upgrade readiness", reads: "bigip.conf, or a UCS", text: "What could stop the config loading, deprecated features, old crypto, and a checklist with the license date." },
  { href: "/fix", Icon: Wrench, title: "Fix commands", reads: "bigip.conf, bigip_base.conf", text: "tmsh commands for the findings the config spells out, as a script to review, with an undo script." },
  { href: "/sanitize", Icon: Eraser, title: "Sanitizer", reads: "any config or log", text: "Replace addresses, names, domains and secrets before sharing a config, keeping subnets and references intact." },
  { href: "/apm", Icon: Workflow, title: "APM visualizer", reads: "bigip.conf with APM", text: "Draw access policies as flowcharts and trace a login through them." },
  { href: "/as3view", Icon: FileJson, title: "AS3 declaration", reads: "AS3 JSON", text: "What a declaration would create, with AS3 checks and the LTM checks on the result; open it as tmsh in any tab." },
  { href: "/waf", Icon: ShieldCheck, title: "WAF policy", reads: "WAF policy JSON or XML", text: "Hardening checklist, violations, staging and a hardened copy of the policy." },
  { href: "/ssl", Icon: FileBadge, title: "SSL report", reads: "bigip.conf, tmsh list sys file ssl-cert", text: "Certificate expiry calendar, weak keys and ciphers, TLS versions, SNI and which virtual servers each certificate protects." },
  { href: "/cve", Icon: ShieldAlert, title: "CVE Matcher", reads: "the configs of your boxes, and an advisory file you download", text: "Each box's version, modules and settings against F5's advisories: what affects it, what needs a setting it does not have, and the version that clears most." },
  { href: "/capacity", Icon: Gauge, title: "CapacityLens", reads: "tmsh show output, taken again and again", text: "Snapshots of tmsh show become trends: when connections, SNAT ports, memory or licensed throughput run out, with a range and the reason." },
  { href: "/harden", Icon: LockKeyhole, title: "Hardening check", reads: "bigip_base.conf with bigip.conf", text: "Management access, accounts, SNMP, logging, port lockdown and TLS as a checklist for an audit, with fix and undo scripts." },
  { href: "/irule", Icon: FileCode, title: "iRule analyzer", reads: "iRules, or bigip.conf", text: "Tcl and event pitfalls, CMP and performance hints, and the profiles each virtual server needs." },
  { href: "/diff", Icon: GitCompare, title: "Config diff", reads: "two configs", text: "What changed between two configs, what it reaches, and which issues it adds or fixes." },
  { href: "/as3", Icon: Braces, title: "AS3 converter", reads: "bigip.conf", text: "Turn LTM objects into an AS3 declaration with a report of what needs checking." },
  { href: "/policy", Icon: Split, title: "iRule to policy", reads: "bigip.conf, or one iRule", text: "Turns simple iRules into local traffic policies, with a script to swap them, and says why the others stay." },
  { href: "/to-nginx", Icon: Shuffle, title: "LTM to NGINX", reads: "bigip.conf", text: "Virtual servers, pools, policies and simple iRules as an nginx.conf, with a list of what cannot be converted." },
  { href: "/gateway-api", Icon: Milestone, title: "Gateway API Converter", reads: "bigip.conf", text: "Virtual servers, policies and simple iRules as Kubernetes Gateway API YAML, tried with made-up requests, with a list of what cannot be converted." },
  { href: "/logs", Icon: ScrollText, title: "Log timeline", reads: "/var/log/ltm, gtm, .gz", text: "Up and down lanes, outages, flapping members, failovers and the config changes before them." },
  { href: "/nginx", Icon: ServerCog, title: "NginxLens", reads: "nginx.conf", text: "Explore nginx configs: structure, routing tests and lint." },
  { href: "/realityreplay", Icon: ServerCrash, title: "RealityReplay", reads: ".har, tshark JSON, pcap; needs the backend", text: "Turn a capture of a flaky service into a mock server that repeats its delays, drips, resets and retries. Edit the calls, scrub secrets, and download a server that needs only Python." },
  { href: "/protodiff", Icon: GitCompareArrows, title: "ProtoDiff", reads: "two live targets, needs the backend", text: "Before an upgrade, send the same RFC edge-case probes to the current and the upgraded proxy, load balancer or gateway, and see every change in behaviour rated by risk. Downloads a report for the change ticket." },
  { href: "/labs", Icon: FlaskConical, title: "LabForge AI", reads: "needs the backend", text: "Generate BIG-IP troubleshooting labs and deploy them to Proxmox or AWS." },
];
const TOOL_KEY: Record<string, string> = { as3view: "as3view", state: "health", ltm: "ltm", gtm: "gtm", apm: "apm", waf: "waf", irule: "irule", logs: "logs", nginx: "nginx" };
const SHARES = new Set(["ltm", "gtm", "apm"]);
// A BIG-IP config can also open in the network and firewall tabs, when it has those parts.
const ALSO: [string, string, RegExp, typeof Waypoints][] = [
  ["net", "Network view", /^net (vlan|self|route) /m, Waypoints],
  ["afm", "Firewall", /^security firewall (policy|rule-list|address-list|management-ip-rules)/m, BrickWall],
  ["path", "Path tracer", /^ltm virtual /m, Route],
  ["fix", "Fix commands", /^(ltm|net|security firewall) /m, Wrench],
];
// Snapshots of one system over time: one per archive, or each full config.
function snapshots(files: InFile[], groups: Group[]): InFile[] | null {
  const by = new Map<string, InFile[]>();
  for (const f of files) { const m = / \(from (.+)\)$/.exec(f.name); if (m && /^bigip(_base)?\.conf/.test(f.name)) by.set(m[1], [...(by.get(m[1]) || []), f]); }
  if (by.size >= 2) return [...by].map(([name, l]) => ({ name, text: l.map((f) => f.text).join("\n") }));
  const full = files.filter((f) => groups.some((g) => g.tool === "ltm" && g.files.includes(f.name)) && /^ltm /m.test(f.text));
  return full.length >= 2 ? full : null;
}
// Several boxes: files from two archives or more, or two full configs or more.
function manyBoxes(files: InFile[], groups: Group[]): boolean {
  const origins = new Set(files.map((f) => / \(from (.+)\)$/.exec(f.name)?.[1]).filter(Boolean));
  if (origins.size >= 2) return true;
  return files.filter((f) => groups.some((g) => g.tool === "ltm" && g.files.includes(f.name)) && /^ltm virtual /m.test(f.text)).length >= 2;
}
// Two units: two archives, or two files that each describe a device.
function haPair(files: InFile[]): InFile[] | null {
  const by = new Map<string, InFile[]>();
  for (const f of files) { const m = / \(from (.+)\)$/.exec(f.name); if (m && !/(^|\/)(ltm|gtm|apm|audit)(\.\d+)?(\.gz)?/.test(f.name)) by.set(m[1], [...(by.get(m[1]) || []), f]); }
  if (by.size === 2) return [...by].map(([name, l]) => ({ name, text: l.map((f) => f.text).join("\n") }));
  const dev = files.filter((f) => /^cm device /m.test(f.text));
  return dev.length === 2 ? dev : null;
}

type Read = { files: InFile[]; notes: string[] } | { name: string; error: string };
const GB = 1024 ** 3;

// Packet captures are binary; the capture tab takes them as base64 text (tools/pcap-viewer/ui.js).
const CAPTURE = /\.(pcap|pcapng|cap|dmp)(\.gz)?$/i;
const CAPTURE_MAX = 200 * 1024 ** 2;
const dataUrl = (b: Blob) => new Promise<string>((yes, no) => { const r = new FileReader(); r.onload = () => yes(String(r.result)); r.onerror = () => no(r.error); r.readAsDataURL(b); });
async function captureText(f: File): Promise<string> {
  let b: Blob = f;
  if (/\.gz$/i.test(f.name)) b = await new Response(f.stream().pipeThrough(new DecompressionStream("gzip"))).blob();
  return (await dataUrl(b)).replace(/^data:[^,]*,/, "data:application/vnd.tcpdump.pcap;base64,");
}

// A plain file gives one text; a UCS, qkview or tar gives every part the tools read.
async function readFile(f: File): Promise<Read> {
  if (OTHER_ARCHIVE.test(f.name)) return { name: f.name, error: "This kind of archive is not opened here. UCS, qkview, .tgz and .tar files are." };
  try {
    if (ARCHIVE.test(f.name)) {
      if (f.size > 2 * GB) return { name: f.name, error: "This archive is larger than 2 GB, too big to unpack in the browser." };
      const u = await unpack(new Uint8Array(await f.arrayBuffer()), f.name);
      return { files: u.files, notes: [`${f.name} (${u.kind}): ${u.files.length ? u.files.map((x) => x.name.replace(/ \(from .*\)$/, "")).join(", ") : "nothing the tools read"}.`, ...u.notes] };
    }
    if (/\.gz$/i.test(f.name)) {
      if (typeof DecompressionStream === "undefined") return { name: f.name, error: "This browser cannot unpack .gz files." };
      return { files: [{ name: f.name, text: await new Response(f.stream().pipeThrough(new DecompressionStream("gzip"))).text() }], notes: [] };
    }
    return { files: [{ name: f.name, text: await f.text() }], notes: [] };
  } catch (e) {
    return { name: f.name, error: e instanceof Error && e.message ? e.message : "The file could not be read." };
  }
}

/** The toolkit's front page: what each tool does, and a drop zone that opens any file in the right one. */
export function StartPage({ deliver, onTour }: { deliver: Deliver; onTour: () => void }) {
  const [result, setResult] = useState<{ groups: Group[]; skipped: { name: string; label: string; why: string }[]; notes?: string[]; files?: InFile[]; capture?: InFile } | null>(null);
  const [busy, setBusy] = useState(false);
  const [over, setOver] = useState(false);
  const [paste, setPaste] = useState("");
  const input = useRef<HTMLInputElement>(null);

  const open = (g: Group) => deliver(TOOL_KEY[g.tool], { text: g.text, name: g.name, share: SHARES.has(g.tool) });
  const compare = (g: Group) => g.pair && deliver("diff", { pair: g.pair });
  // Everything the health report reads, in one go: configs and WAF policies.
  const healthFiles = (gs: Group[]) => gs.filter((g) => ["ltm", "gtm", "apm", "waf", "state"].includes(g.tool)).map((g) => ({ name: g.name, text: g.text }));

  async function take(files: File[]) {
    if (!files.length) return;
    // A capture on its own opens straight away. With configs, the configs are sorted as usual and the capture is named.
    const caps = files.filter((f) => CAPTURE.test(f.name));
    const cap = caps[0];
    if (cap && files.length === caps.length) {
      if (cap.size > CAPTURE_MAX) {
        setResult({ groups: [], skipped: [{ name: cap.name, label: "Too big to hand over", why: "Open captures over 200 MB in the Packet capture tab itself." }] });
        return;
      }
      setBusy(true);
      try {
        deliver("pcap", { text: await captureText(cap), name: cap.name });
        setResult(caps.length > 1 ? { groups: [], skipped: caps.slice(1).map((c) => ({ name: c.name, label: "Not opened", why: "The Packet capture tab shows one capture at a time." })) } : null);
      } catch {
        setResult({ groups: [], skipped: [{ name: cap.name, label: "Not read", why: "The capture could not be read." }] });
      }
      setBusy(false);
      return;
    }
    files = files.filter((f) => !CAPTURE.test(f.name));
    setBusy(true);
    const read = await Promise.all(files.map(readFile));
    const ok = read.flatMap((x) => ("files" in x ? x.files : [])), bad = read.filter((x): x is { name: string; error: string } => "error" in x);
    const notes = read.flatMap((x) => ("notes" in x ? x.notes : []));
    const r = groupFiles(ok);
    const skipped = [...r.skipped, ...bad.map((b) => ({ name: b.name, label: "Not read", why: b.error })), ...caps.map((c) => ({ name: c.name, label: "Packet capture", why: "Open it in the Packet capture tab; the config opened here gives its addresses their names." }))];
    setBusy(false);
    // One clear match opens straight away; anything else (an archive always) is shown so the person can choose.
    if (r.groups.length === 1 && !r.groups[0].pair && !skipped.length && !notes.length && !manyBoxes(ok, r.groups)) {
      setResult(null);
      open(r.groups[0]);
      return;
    }
    // With logs or configs next to it, the capture can be replayed against them.
    const capture = cap && cap.size <= CAPTURE_MAX ? await captureText(cap).then((text) => ({ name: cap.name, text }), () => undefined) : undefined;
    setResult({ groups: r.groups, skipped, notes, files: ok, capture });
  }
  function takePaste() {
    const r = groupFiles([{ name: "pasted text", text: paste }]);
    if (r.groups.length === 1) {
      open(r.groups[0]);
      setPaste("");
      setResult(null);
    } else setResult(r);
  }
  const onDrop = (e: DragEvent) => {
    e.preventDefault();
    setOver(false);
    take([...e.dataTransfer.files]);
  };

  return (
    <div className="h-full overflow-auto" onDragOver={(e) => { if ([...e.dataTransfer.types].includes("Files")) { e.preventDefault(); setOver(true); } }} onDragLeave={(e) => { if (e.currentTarget === e.target) setOver(false); }} onDrop={onDrop}>
      <div className="mx-auto flex max-w-5xl flex-col gap-6 px-4 py-8 sm:px-6">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">F5 Toolkit</h1>
          <p className="mt-1 max-w-3xl text-slate-300">Read, check and troubleshoot BIG-IP configs, logs and WAF policies in your browser. Drop a file here and it opens in the right tool.</p>
          <p className="mt-3 text-sm text-slate-300"><button type="button" onClick={onTour} className="mr-3 min-h-9 rounded-md border border-cyan-700 px-3 font-medium text-cyan-100 hover:bg-cyan-950/60 focus-visible:outline-2 focus-visible:outline-cyan-500">Take the tour</button>New here? Six short steps, with a demo config.</p>
        </div>

        {DEMO && (
          <p className="rounded-lg border border-cyan-800 bg-cyan-950/30 p-3 text-sm text-slate-200">
            This is the hosted demo. The tools run in your browser, and files you open are not uploaded. Check your company&apos;s rules before you open a real config on any website, or <a href={REPO} className="text-cyan-300 underline underline-offset-2 hover:text-cyan-100">run your own copy</a>.
          </p>
        )}

        <section aria-label="Open a file" className="grid gap-3 lg:grid-cols-[3fr_2fr]">
          <button
            type="button"
            onClick={() => input.current?.click()}
            className={`flex min-h-44 flex-col items-center justify-center gap-2 rounded-xl border-2 border-dashed px-6 py-8 text-center transition focus-visible:outline-2 focus-visible:outline-cyan-500 ${over ? "border-cyan-400 bg-cyan-950/30" : "border-slate-700 bg-slate-900/60 hover:border-slate-500"}`}
          >
            <FileUp className="h-8 w-8 text-cyan-400" aria-hidden />
            <span className="text-lg font-semibold text-white">{busy ? "Reading…" : "Drop files here, or choose them"}</span>
            <span className="max-w-md text-sm text-slate-400">A UCS or qkview archive, or bigip.conf, bigip_base.conf, bigip_gtm.conf, ltm logs (rotated .gz too), WAF policy JSON or XML, iRules, nginx.conf, packet captures. Drop two configs to compare them.</span>
          </button>
          <input ref={input} type="file" multiple className="sr-only" tabIndex={-1} aria-hidden onChange={(e) => { take([...(e.target.files ?? [])]); e.target.value = ""; }} />
          <div className="flex flex-col gap-2 rounded-xl border border-slate-800 bg-slate-900/60 p-3">
            <label htmlFor="paste" className="flex items-center gap-2 text-sm font-medium text-slate-300"><ClipboardPaste className="h-4 w-4" aria-hidden />Or paste text</label>
            <textarea id="paste" value={paste} onChange={(e) => setPaste(e.target.value)} spellCheck={false} placeholder="tmsh list ltm, a log excerpt, a WAF policy…" className="min-h-24 flex-1 resize-none rounded-md border border-slate-700 bg-slate-950 p-2 font-mono text-xs text-slate-200 focus:border-cyan-500 focus:outline-none" />
            <button type="button" disabled={!paste.trim()} onClick={takePaste} className="min-h-9 rounded-md bg-cyan-600 px-3 text-sm font-semibold text-white hover:bg-cyan-500 disabled:cursor-not-allowed disabled:opacity-40 focus-visible:outline-2 focus-visible:outline-cyan-300">Open it in the right tool</button>
          </div>
        </section>

        {result && (
          <section aria-label="What was found" aria-live="polite" className="flex flex-col gap-2 rounded-xl border border-slate-700 bg-slate-900 p-4">
            <h2 className="font-semibold text-white">{result.groups.length ? "Pick where to open them" : "Nothing the toolkit can open"}</h2>
            {result.notes?.map((n) => (
              <p key={n} className="text-sm text-slate-300">{n}</p>
            ))}
            {healthFiles(result.groups).length > 0 && (
              <button
                type="button"
                onClick={() => deliver("health", { pair: healthFiles(result.groups) })}
                className="flex min-h-9 items-center gap-2 self-start rounded-md bg-emerald-600 px-3 text-sm font-semibold text-white hover:bg-emerald-500 focus-visible:outline-2 focus-visible:outline-emerald-300"
              >
                <HeartPulse className="h-4 w-4" aria-hidden />
                Health report for all of these
              </button>
            )}
            {result.files && result.files.length > 0 && (
              <div className="flex flex-wrap gap-2">
                {manyBoxes(result.files, result.groups) && (
                  <button type="button" onClick={() => deliver("fleet", { pair: result.files! })} className="flex min-h-9 items-center gap-2 rounded-md bg-cyan-700 px-3 text-sm font-semibold text-white hover:bg-cyan-600 focus-visible:outline-2 focus-visible:outline-cyan-300">
                    <Boxes className="h-4 w-4" aria-hidden />Fleet view
                  </button>
                )}
                {manyBoxes(result.files, result.groups) && (
                  <button type="button" onClick={() => deliver("search", { pair: result.files! })} className="flex min-h-9 items-center gap-2 rounded-md border border-slate-600 px-3 text-sm text-slate-100 hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-cyan-500">
                    <SearchCode className="h-4 w-4" aria-hidden />Fleet search
                  </button>
                )}
                {result.groups.some((g) => g.tool === "ltm") && (
                  <button type="button" onClick={() => deliver("cve", { pair: result.files! })} className="flex min-h-9 items-center gap-2 rounded-md border border-slate-600 px-3 text-sm text-slate-100 hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-cyan-500">
                    <ShieldAlert className="h-4 w-4" aria-hidden />CVE Matcher
                  </button>
                )}
                {result.groups.some((g) => g.tool === "ltm") && (
                  <button type="button" onClick={() => deliver("failurelab", { pair: result.files! })} className="flex min-h-9 items-center gap-2 rounded-md border border-slate-600 px-3 text-sm text-slate-100 hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-cyan-500">
                    <Unplug className="h-4 w-4" aria-hidden />FailureLab
                  </button>
                )}
                {result.groups.some((g) => g.tool === "ltm") && (
                  <button type="button" onClick={() => deliver("harden", { pair: result.groups.filter((g) => g.tool === "ltm").map((g) => ({ name: g.name, text: g.text })) })} className="flex min-h-9 items-center gap-2 rounded-md border border-slate-600 px-3 text-sm text-slate-100 hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-cyan-500">
                    <LockKeyhole className="h-4 w-4" aria-hidden />Hardening check
                  </button>
                )}
                {(result.capture || (result.groups.some((g) => g.tool === "logs") && result.groups.some((g) => g.tool === "ltm"))) && (
                  <button type="button" onClick={() => deliver("replay", { pair: [...(result.capture ? [result.capture] : []), ...result.files!] })} className="flex min-h-9 items-center gap-2 rounded-md bg-cyan-700 px-3 text-sm font-semibold text-white hover:bg-cyan-600 focus-visible:outline-2 focus-visible:outline-cyan-300">
                    <Clapperboard className="h-4 w-4" aria-hidden />ChronoPacket
                  </button>
                )}
                {haPair(result.files) && (
                  <button type="button" onClick={() => deliver("ha", { pair: haPair(result.files!)! })} className="flex min-h-9 items-center gap-2 rounded-md border border-slate-600 px-3 text-sm text-slate-100 hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-cyan-500">
                    <Combine className="h-4 w-4" aria-hidden />Check as an HA pair
                  </button>
                )}
                {result.groups.some((g) => g.tool === "ltm") && (
                  <button type="button" onClick={() => deliver("upgrade", { pair: result.groups.filter((g) => ["ltm", "gtm", "apm"].includes(g.tool)).map((g) => ({ name: g.name, text: g.text })) })} className="flex min-h-9 items-center gap-2 rounded-md border border-slate-600 px-3 text-sm text-slate-100 hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-cyan-500">
                    <CircleArrowUp className="h-4 w-4" aria-hidden />Upgrade readiness
                  </button>
                )}
                {result.groups.some((g) => g.tool === "as3view") && result.groups.some((g) => g.tool === "ltm") && (
                  <button type="button" onClick={() => deliver("as3view", { pair: result.groups.filter((g) => g.tool === "as3view" || g.tool === "ltm").map((g) => ({ name: g.name, text: g.text })) })} className="flex min-h-9 items-center gap-2 rounded-md border border-slate-600 px-3 text-sm text-slate-100 hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-cyan-500">
                    <FileJson className="h-4 w-4" aria-hidden />Compare the AS3 declaration with this config
                  </button>
                )}
                {result.groups.some((g) => g.tool === "gtm") && (
                  <button type="button" onClick={() => deliver("dns", { pair: result.files! })} className="flex min-h-9 items-center gap-2 rounded-md border border-slate-600 px-3 text-sm text-slate-100 hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-cyan-500">
                    <Radar className="h-4 w-4" aria-hidden />DNS end to end
                  </button>
                )}
                {snapshots(result.files, result.groups) && (
                  <button type="button" onClick={() => deliver("drift", { pair: snapshots(result.files!, result.groups)! })} className="flex min-h-9 items-center gap-2 rounded-md border border-slate-600 px-3 text-sm text-slate-100 hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-cyan-500">
                    <History className="h-4 w-4" aria-hidden />Drift over time
                  </button>
                )}
                {result.groups.some((g) => g.tool === "ltm") && (
                  <button type="button" onClick={() => deliver("report", { pair: result.groups.filter((g) => ["ltm", "gtm", "state"].includes(g.tool)).map((g) => ({ name: g.name, text: g.text })) })} className="flex min-h-9 items-center gap-2 rounded-md border border-slate-600 px-3 text-sm text-slate-100 hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-cyan-500">
                    <ClipboardList className="h-4 w-4" aria-hidden />Handover report
                  </button>
                )}
                <button type="button" onClick={() => deliver("sanitize", { pair: result.files! })} className="flex min-h-9 items-center gap-2 rounded-md border border-slate-600 px-3 text-sm text-slate-100 hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-cyan-500">
                  <Eraser className="h-4 w-4" aria-hidden />Sanitize all of these
                </button>
              </div>
            )}
            {result.groups.map((g) => (
              <div key={g.tool} className="flex flex-wrap items-center gap-3 rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                <div className="min-w-0 flex-1">
                  <p className="font-medium text-slate-100">{g.label} <span className="text-slate-400">· {g.files.join(", ")}</span></p>
                  <p className="text-sm text-slate-400">{g.note}</p>
                </div>
                {g.pair && (
                  <button type="button" onClick={() => compare(g)} className="flex min-h-9 items-center gap-2 rounded-md border border-slate-600 px-3 text-sm text-slate-100 hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-cyan-500">
                    <GitCompare className="h-4 w-4" aria-hidden />Compare {g.pair[0].name} → {g.pair[1].name}
                  </button>
                )}
                {g.tool === "ltm" && ALSO.filter(([, , re]) => re.test(g.text)).map(([key, label, , Icon]) => (
                  <button key={key} type="button" onClick={() => { const st = result.groups.filter((x) => x.tool === "state"); deliver(key, st.length && key === "path" ? { pair: [g, ...st].map((x) => ({ name: x.name, text: x.text })) } : { text: g.text, name: g.name }); }} className="flex min-h-9 items-center gap-2 rounded-md border border-slate-600 px-3 text-sm text-slate-100 hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-cyan-500">
                    <Icon className="h-4 w-4" aria-hidden />{label}
                  </button>
                ))}
                <button type="button" onClick={() => open(g)} className="flex min-h-9 items-center gap-2 rounded-md bg-cyan-600 px-3 text-sm font-semibold text-white hover:bg-cyan-500 focus-visible:outline-2 focus-visible:outline-cyan-300">
                  Open in {toolLabel(g.tool)}<ArrowRight className="h-4 w-4" aria-hidden />
                </button>
              </div>
            ))}
            {result.skipped.map((s) => (
              <p key={s.name} className="flex items-start gap-2 text-sm text-slate-400"><FileWarning className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" aria-hidden /><span><span className="text-slate-200">{s.name}</span>: {s.label}. {s.why}</span></p>
            ))}
            <button type="button" onClick={() => setResult(null)} className="self-start text-sm text-slate-400 underline-offset-2 hover:underline">Close</button>
          </section>
        )}

        <section aria-label="Tools">
          <h2 className="mb-3 font-semibold text-white">The tools</h2>
          <ul className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {CARDS.map(({ href, Icon, title, reads, text }) => (
              <li key={href}>
                <Link href={href} className="flex h-full flex-col gap-1.5 rounded-xl border border-slate-800 bg-slate-900/60 p-4 transition hover:border-slate-600 hover:bg-slate-900 focus-visible:outline-2 focus-visible:outline-cyan-500">
                  <span className="flex items-center gap-2 font-semibold text-white"><Icon className="h-4 w-4 text-cyan-400" aria-hidden />{title}</span>
                  <span className="text-sm text-slate-300">{text}</span>
                  <span className="mt-auto pt-1 text-xs text-slate-400">Reads: {reads}</span>
                </Link>
              </li>
            ))}
          </ul>
        </section>

        <p className="flex items-start gap-2 text-sm text-slate-400">
          <Lock className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" aria-hidden />
          Files you open here are read in this browser and stay in this page. The tools cannot send anything over the network. Only LabForge AI and &ldquo;Ask about a config&rdquo; talk to a server: the backend you run yourself. Asking is off until you switch it on there, and it shows everything before it is sent.
        </p>
      </div>
    </div>
  );
}

"use client";

import { Activity, Gauge, Milestone, Swords, Unplug, Bomb, Handshake, ShieldAlert, SlidersHorizontal, BrickWall, NotebookPen, TestTubeDiagonal, Timer, Clapperboard, GraduationCap, GitCompareArrows, Boxes, Braces, ChevronDown, FileJson, Radar, HardDrive, ClipboardList, History, CircleArrowUp, ClipboardCheck, Combine, Eraser, FileBadge, FileCode, FlaskConical, GitCompare, Globe, HeartPulse, House, Link2, MessageCircleQuestion, Network, ScrollText, SearchCode, ServerCog, ServerCrash, Route, Search, ShieldCheck, Shuffle, Split, LockKeyhole, Waypoints, Workflow, Wrench, X } from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useCallback, useEffect, useRef, useState, useSyncExternalStore, type ReactNode } from "react";

import { createHub, type BusMessage, type Shared } from "@/lib/hub";
import { askAboutConfig } from "@/lib/ask";
import { BASE_PATH, DEMO, REPO } from "@/lib/site";
import { forget, recall, remember, rememberOn, setRemember } from "@/lib/memory";

import { LabForge } from "./LabForge";
import { ProtoDiff } from "./ProtoDiff";
import { RealityReplay } from "./RealityReplay";
import { StartPage, type Deliver } from "./StartPage";
import { TOUR, Tour } from "./Tour";

export const GROUPS = [
  { key: "understand", label: "Understand", about: "Read a config" },
  { key: "troubleshoot", label: "Troubleshoot", about: "Find why something fails" },
  { key: "change", label: "Change", about: "Plan and make changes" },
  { key: "share", label: "Share", about: "Hand over or share safely" },
] as const;

const TOOLS = [
  { href: "/", key: "start", label: "Start", short: "Start", Icon: House, src: null, group: "", about: "Drop any file or archive" },
  { href: "/health", key: "health", label: "Health report", short: "Health", Icon: HeartPulse, src: "/tools/health-report.html", group: "", about: "Every check in one report" },
  { href: "/fleet", key: "fleet", label: "Fleet view", short: "Fleet", Icon: Boxes, src: "/tools/fleet-view.html", group: "understand", about: "Many BIG-IPs on one page" },
  { href: "/search", key: "search", label: "Fleet search", short: "Search", Icon: SearchCode, src: "/tools/fleet-search.html", group: "understand", about: "Where something is used, and what stops without it" },
  { href: "/ltm", key: "ltm", label: "LTM viewer", short: "LTM", Icon: Network, src: "/tools/ltm-viewer.html", group: "understand", about: "Virtual servers, pools, nodes, tracer" },
  { href: "/gtm", key: "gtm", label: "GTM viewer", short: "GTM", Icon: Globe, src: "/tools/gtm-viewer.html", group: "understand", about: "Wide IPs, pools, data centers" },
  { href: "/apm", key: "apm", label: "APM visualizer", short: "APM", Icon: Workflow, src: "/tools/apm-visualizer.html", group: "understand", about: "Access policies as flowcharts" },
  { href: "/net", key: "net", label: "Network view", short: "Network", Icon: Waypoints, src: "/tools/network-view.html", group: "understand", about: "VLANs, self IPs, routes" },
  { href: "/afm", key: "afm", label: "Firewall (AFM)", short: "AFM", Icon: BrickWall, src: "/tools/firewall-viewer.html", group: "understand", about: "Firewall policies and lists" },
  { href: "/as3view", key: "as3view", label: "AS3 declaration", short: "AS3 in", Icon: FileJson, src: "/tools/as3-viewer.html", group: "understand", about: "What a declaration creates, checked" },
  { href: "/waf", key: "waf", label: "WAF policy", short: "WAF", Icon: ShieldCheck, src: "/tools/waf-viewer.html", group: "understand", about: "ASM / Advanced WAF policies" },
  { href: "/ssl", key: "ssl", label: "SSL report", short: "SSL", Icon: FileBadge, src: "/tools/ssl-report.html", group: "understand", about: "Certificates, ciphers, TLS" },
  { href: "/cve", key: "cve", label: "CVE Matcher", short: "CVEs", Icon: ShieldAlert, src: "/tools/cve-matcher.html", group: "understand", about: "Which F5 advisories really affect each box" },
  { href: "/capacity", key: "capacity", label: "CapacityLens", short: "Capacity", Icon: Gauge, src: "/tools/capacity-lens.html", group: "understand", about: "When connections, SNAT ports or throughput run out" },
  { href: "/harden", key: "harden", label: "Hardening check", short: "Harden", Icon: LockKeyhole, src: "/tools/harden.html", group: "understand", about: "Who can manage the box, and how" },
  { href: "/irule", key: "irule", label: "iRule analyzer", short: "iRule", Icon: FileCode, src: "/tools/irule-analyzer.html", group: "understand", about: "iRule pitfalls and needs" },
  { href: "/nginx", key: "nginx", label: "NginxLens", short: "Nginx", Icon: ServerCog, src: "/tools/nginxlens.html", group: "understand", about: "nginx.conf explorer" },
  { href: "/ask", key: "ask", label: "Ask about a config", short: "Ask", Icon: MessageCircleQuestion, src: "/tools/ask-config.html", group: "troubleshoot", about: "AI answers on a cleaned config (off by default)" },
  { href: "/path", key: "path", label: "Path tracer", short: "Path", Icon: Route, src: "/tools/path-tracer.html", group: "troubleshoot", about: "One connection end to end" },
  { href: "/dns", key: "dns", label: "DNS end to end", short: "DNS", Icon: Radar, src: "/tools/dns-path.html", group: "troubleshoot", about: "A name to the BIG-IP that serves it" },
  { href: "/ha", key: "ha", label: "HA pair check", short: "HA", Icon: Combine, src: "/tools/ha-check.html", group: "troubleshoot", about: "Compare two units" },
  { href: "/logs", key: "logs", label: "Log timeline", short: "Logs", Icon: ScrollText, src: "/tools/log-timeline.html", group: "troubleshoot", about: "Outages, flaps, failovers" },
  { href: "/pcap", key: "pcap", label: "Packet capture", short: "Capture", Icon: Activity, src: "/tools/pcap-viewer.html", group: "troubleshoot", about: "Both sides of a connection, resets, losses, TLS" },
  { href: "/blast", key: "blast", label: "BlastBoard", short: "Blast", Icon: Bomb, src: "/tools/blastboard.html", group: "troubleshoot", about: "Paste output, see what an incident hits" },
  { href: "/replay", key: "replay", label: "ChronoPacket", short: "Chrono", Icon: Clapperboard, src: "/tools/chronopacket.html", group: "troubleshoot", about: "Packets, logs and config on one playhead" },
  { href: "/waf-tuner", key: "waftune", label: "WAF Tuner", short: "WAF Tuner", Icon: SlidersHorizontal, src: "/tools/waf-tuner.html", group: "troubleshoot", about: "False positives and attacks in ASM logs, and narrow exceptions" },
  { href: "/postmortem", key: "forge", label: "PostmortemForge", short: "Postmortem", Icon: NotebookPen, src: "/tools/postmortem.html", group: "troubleshoot", about: "A postmortem where every claim has its evidence" },
  { href: "/realityreplay", key: "realityreplay", label: "RealityReplay", short: "Mock", Icon: ServerCrash, src: null, group: "troubleshoot", about: "A mock server that fails like the capture did (backend)" },
  { href: "/diff", key: "diff", label: "Config diff", short: "Diff", Icon: GitCompare, src: "/tools/config-diff.html", group: "troubleshoot", about: "What changed between two configs" },
  { href: "/drift", key: "drift", label: "Drift over time", short: "Drift", Icon: History, src: "/tools/drift-timeline.html", group: "troubleshoot", about: "What changed across many snapshots" },
  { href: "/review", key: "review", label: "Change review", short: "Review", Icon: ClipboardCheck, src: "/tools/change-review.html", group: "change", about: "Risk, impact and undo of a planned change" },
  { href: "/failurelab", key: "failurelab", label: "FailureLab", short: "FailureLab", Icon: Unplug, src: "/tools/failure-lab.html", group: "change", about: "What stops if a server, a box or a site goes away" },
  { href: "/cutover", key: "cutover", label: "CutoverPilot", short: "Cutover", Icon: Timer, src: "/tools/cutoverpilot.html", group: "change", about: "Go, no-go or roll back in a maintenance window" },
  { href: "/cipherlab", key: "cipherlab", label: "CipherLab", short: "CipherLab", Icon: Handshake, src: "/tools/cipherlab.html", group: "change", about: "Which clients break if you drop a TLS version or cipher" },
  { href: "/ruletwin", key: "ruletwin", label: "RuleTwin", short: "RuleTwin", Icon: TestTubeDiagonal, src: "/tools/ruletwin.html", group: "change", about: "Run, debug and test iRules without a BIG-IP" },
  { href: "/upgrade", key: "upgrade", label: "Upgrade readiness", short: "Upgrade", Icon: CircleArrowUp, src: "/tools/upgrade-check.html", group: "change", about: "Before you upgrade" },
  { href: "/fix", key: "fix", label: "Fix commands", short: "Fix", Icon: Wrench, src: "/tools/fix-script.html", group: "change", about: "tmsh fix and undo scripts" },
  { href: "/as3", key: "as3", label: "AS3 converter", short: "AS3", Icon: Braces, src: "/tools/as3-converter.html", group: "change", about: "tmsh to AS3 declaration" },
  { href: "/policy", key: "policy", label: "iRule to policy", short: "Policy", Icon: Split, src: "/tools/irule-policy.html", group: "change", about: "Simple iRules as traffic policies" },
  { href: "/to-nginx", key: "tonginx", label: "LTM to NGINX", short: "To NGINX", Icon: Shuffle, src: "/tools/nginx-converter.html", group: "change", about: "Virtual servers as an nginx.conf" },
  { href: "/gateway-api", key: "gwapi", label: "Gateway API Converter", short: "Gateway API", Icon: Milestone, src: "/tools/gateway-api.html", group: "change", about: "Virtual servers and policies as Kubernetes YAML" },
  { href: "/protodiff", key: "protodiff", label: "ProtoDiff", short: "ProtoDiff", Icon: GitCompareArrows, src: null, group: "change", about: "Compare two versions of a proxy before upgrading (backend)" },
  { href: "/labs", key: "labs", label: "LabForge AI", short: "Labs", Icon: FlaskConical, src: null, group: "change", about: "Build and deploy labs (backend)" },
  { href: "/report", key: "report", label: "Handover report", short: "Report", Icon: ClipboardList, src: "/tools/handover-report.html", group: "share", about: "One document to print or send" },
  { href: "/lesson", key: "lesson", label: "TraceLesson", short: "Lesson", Icon: GraduationCap, src: "/tools/tracelesson.html", group: "share", about: "Turn a trace into an interactive lesson" },
  { href: "/dojo", key: "dojo", label: "PacketDojo", short: "Dojo", Icon: Swords, src: "/tools/packet-dojo.html", group: "share", about: "Find the cause in a trace, three times a day" },
  { href: "/sanitize", key: "sanitize", label: "Sanitizer", short: "Sanitize", Icon: Eraser, src: "/tools/sanitizer.html", group: "share", about: "Remove what identifies you" },
] as const;
type Tool = (typeof TOOLS)[number];
const noSubscribe = () => () => {};
// The "remember" flag lives in localStorage; this lets React re-read it after a change.
const memoryListeners = new Set<() => void>();
const subscribeMemory = (f: () => void) => { memoryListeners.add(f); return () => { memoryListeners.delete(f); }; };
const notifyMemory = () => { for (const f of memoryListeners) f(); };
// Extra words the tool switcher matches.
const KEYWORDS: Record<string, string> = {
  capacity: "capacity trend forecast growth connections snat ports exhaustion throughput license memory cpu", failurelab: "what if failure outage take out member node data center redundancy single point of failure disaster", gwapi: "kubernetes k8s gateway api httproute yaml ingress convert migrate container", dojo: "learn training quiz challenge game packet trace exercise score daily practice",
  start: "drop open file ucs qkview archive", health: "report summary findings all checks", ltm: "virtual server pool node monitor profile persistence trace",
  gtm: "dns wide ip wideip gslb", apm: "access login vpn sso", net: "vlan self ip route trunk route domain interface", afm: "firewall acl rule address list",
  waf: "asm security policy attack", waftune: "asm awaf violation signature false positive exception tuning log support id block", cve: "vulnerability advisory security patch upgrade exploited kev nvd k article hotfix", cipherlab: "tls ssl cipher handshake client compatibility tls 1.0 1.1 1.2 1.3 deprecate disable simulate", ssl: "certificate cert expiry tls cipher sni", irule: "tcl script", ruletwin: "irule simulator debugger debug step breakpoint unit test tcl run emulator", cutover: "maintenance window runbook plan rollback backout go no-go mop method of procedure checklist", forge: "postmortem post-mortem rca root cause analysis incident review timeline action items", nginx: "nginx",
  path: "connection flow snat route reply asymmetric", ha: "failover sync device trust pair cluster standby active", logs: "log outage flap events",
  ask: "ai question chat explain why llm assistant", review: "change plan approve risk impact rollback undo maintenance window cab", diff: "compare change before after", upgrade: "version release license", fix: "tmsh script remediate commands", as3: "declaration json automation",
  search: "find address ip name where used retire decommission server impact", harden: "security audit compliance hardening lockdown password snmp ntp syslog management", protodiff: "protodiff upgrade firmware regression behaviour behavior diff compare before after staging production proxy load balancer waf ingress gateway rfc edge case http framing tls alpn sni probe cab change advisory", realityreplay: "realityreplay mock server har pcap tshark replay stub simulate flaky slow drip latency jitter timeout tcp reset rst retry 502 truncated ci qa test wiremock", blast: "blast radius whiteboard p1 incident triage outage dependency graph root cause curl tmsh kubectl traceroute mtr netstat ss 502 war room", lesson: "lesson teach training course classroom quiz trace curl tshark sequence diagram mermaid tls handshake dns cname 502 explain", replay: "incident replay time travel timeline post-mortem postmortem incident outage playback debugger rca root cause", pcap: "tcpdump wireshark pcap packets reset rst retransmission handshake trace sniff",
  policy: "irule local traffic policy convert replace", tonginx: "nginx migrate convert migration",
  fleet: "fleet many boxes devices inventory estate overview all bigips", as3view: "as3 json declaration tenant application automation toolchain", labs: "lab deploy proxmox aws", dns: "gtm wide ip resolve name answer gslb query", drift: "history timeline snapshots changes over time audit", report: "handover document pdf print customer review summary", sanitize: "anonymize redact scrub privacy share",
};


/**
 * Navigation plus the tools themselves. A tool mounts on first visit and then stays mounted:
 * page-level state preservation would tear down effects on every tab switch, which closes
 * BIG-IP console sockets and stops deployment polling. Inactive tools are `invisible` rather
 * than `display: none` so the terminal and the diagram canvases keep their size and scroll.
 *
 * The shell is also a small message hub for the tool frames (tools/shared/bus.js): a config
 * loaded in one tool is offered to the others, and a tool can ask to open another tab on an
 * object. Shared configs live only in this page's memory; nothing is stored or sent anywhere.
 */
export function ToolkitShell({ children }: { children: ReactNode }) {
  // The offline copy uses folder URLs (/ltm/), so a trailing slash is ignored.
  const pathname = usePathname().replace(/(.)\/$/, "$1");
  const router = useRouter();
  const active = TOOLS.find((t) => t.href === pathname);
  const [opened, setOpened] = useState<string[]>(active ? [active.href] : []);
  if (active && !opened.includes(active.href)) setOpened([...opened, active.href]);

  const frames = useRef(new Map<string, HTMLIFrameElement>()); // tool key -> frame
  const [sharedLabel, setSharedLabel] = useState<Shared | null>(null);
  const [menu, setMenu] = useState("");
  const [palette, setPalette] = useState(false);
  const mac = useSyncExternalStore(noSubscribe, () => /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent), () => false);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && !e.altKey && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPalette(true);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  // A menu closes when the page changes.
  const [lastPath, setLastPath] = useState(pathname);
  if (lastPath !== pathname) {
    setLastPath(pathname);
    setMenu("");
  }
  const routerRef = useRef(router);
  useEffect(() => {
    routerRef.current = router;
  }, [router]);
  // The message hub (src/lib/hub.ts) lives as long as the shell and reaches the frames and the router through refs.
  const hubRef = useRef<ReturnType<typeof createHub> | null>(null);
  useEffect(() => {
    const hub = createHub({
      send: (key, m) => frames.current.get(key)?.contentWindow?.postMessage(m, window.location.origin),
      open: (key) => {
        const tool = TOOLS.find((t) => t.key === key);
        if (!tool) return;
        setOpened((o) => (o.includes(tool.href) ? o : [...o, tool.href]));
        routerRef.current.push(tool.href);
      },
      onShared: (s) => { setSharedLabel(s); void remember(s); },
      canOpen: (key) => TOOLS.some((t) => t.key === key && t.src),
      onPalette: () => setPalette(true),
      onAsk: askAboutConfig,
    });
    hubRef.current = hub;
    // A config remembered on this device comes back after a reload.
    void recall().then((s) => { if (s) hub.restore({ kind: s.kind, text: s.text, name: s.name, from: s.from }); });
    const origin = window.location.origin;
    const onMessage = (e: MessageEvent) => {
      if (e.origin !== origin) return;
      const from = [...frames.current].find(([, f]) => f.contentWindow === e.source)?.[0];
      if (from) hub.receive(from, e.data as BusMessage);
    };
    window.addEventListener("message", onMessage);
    // A frame that loaded before this listener existed said hello to nobody: ask again.
    hub.ping(frames.current.keys());
    return () => window.removeEventListener("message", onMessage);
  }, []);

  const deliver: Deliver = useCallback((key, payload) => hubRef.current?.deliver(key, payload), []);
  // The guided tour opens the demo config in one tab after another.
  const [tour, setTour] = useState<number | null>(null);
  const tourStep = useCallback(async (i: number) => {
    const { key } = TOUR[i];
    setTour(i);
    if (key === "start") { routerRef.current.push("/"); return; }
    const res = await fetch(`${BASE_PATH}/tools/demo.conf`).catch(() => null);
    if (res?.ok) deliver(key, { text: await res.text(), name: "demo config" });
  }, [deliver]);
  const clearShared = () => hubRef.current?.clear();
  const [memOpen, setMemOpen] = useState(false);
  const memOn = useSyncExternalStore(subscribeMemory, rememberOn, () => false);
  const fromLabel = sharedLabel ? TOOLS.find((t) => t.key === sharedLabel.from)?.label : "";

  return (
    <div className="flex h-full flex-col text-slate-100">
      <nav aria-label="Tools" className="flex shrink-0 items-center gap-1 border-b border-slate-800 bg-slate-900 px-3 py-1.5">
        <span className="mr-2 hidden text-sm font-bold tracking-tight lg:inline">F5 Toolkit</span>
        <div className="flex min-w-0 items-center gap-1 overflow-x-auto">
          {TOOLS.filter((t) => !t.group).map((t) => <NavLink key={t.href} t={t} current={active?.href === t.href} />)}
          {GROUPS.map((g) => (
            <GroupMenu key={g.key} label={g.label} tools={TOOLS.filter((t) => t.group === g.key)} active={active} open={menu === g.key} setOpen={(o) => setMenu(o ? g.key : "")} />
          ))}
        </div>
        <button
          type="button"
          onClick={() => setPalette(true)}
          className="ml-1 flex min-h-9 shrink-0 items-center gap-2 rounded-md border border-slate-700 px-2.5 text-sm text-slate-300 hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-cyan-500"
        >
          <Search className="h-4 w-4" aria-hidden />
          <span className="sr-only md:not-sr-only">Find a tool</span>
          <kbd aria-hidden className="hidden rounded border border-slate-600 px-1 text-[11px] text-slate-400 md:inline">{mac ? "⌘K" : "Ctrl K"}</kbd>
        </button>
        <MemoryMenu open={memOpen} setOpen={setMemOpen} on={memOn} onToggle={(on) => { const saved = setRemember(on, sharedLabel); notifyMemory(); void saved.then(notifyMemory); }} onForget={() => { clearShared(); void forget(); }} hasShared={!!sharedLabel} />
        {sharedLabel && (
          <span
            className="ml-auto flex shrink-0 items-center gap-1.5 rounded-full border border-slate-700 py-0.5 pr-1 pl-2.5 text-xs text-slate-300"
            title="Tabs that can read this config are offered it. It stays in this page only."
          >
            <Link2 className="h-3.5 w-3.5" aria-hidden />
            <span className="hidden sm:inline">
              Shared: {sharedLabel.name || "pasted config"}
              <span className="hidden md:inline"> from {fromLabel}</span>
            </span>
            <button
              type="button"
              onClick={clearShared}
              aria-label="Stop sharing this config with other tabs"
              className="grid h-6 w-6 place-items-center rounded-full hover:bg-slate-700 focus-visible:outline-2 focus-visible:outline-cyan-500"
            >
              <X className="h-3.5 w-3.5" aria-hidden />
            </button>
          </span>
        )}
      </nav>
      {palette && <Palette tools={TOOLS} onClose={() => setPalette(false)} onPick={(t) => { setPalette(false); router.push(t.href); }} />}
      <div className="relative min-h-0 flex-1">
        {TOOLS.filter((t) => opened.includes(t.href)).map(({ href, key, label, src }) => (
          <div key={href} className={`absolute inset-0 overflow-auto ${active?.href === href ? "" : "invisible"}`}>
            {src ? (
              <iframe
                ref={(el) => {
                  // React calls this with null and then the element on re-renders, so only the element is
                  // recorded here. Tools stay mounted; a reloaded frame says hello again.
                  if (el) frames.current.set(key, el);
                }}
                onLoad={(e) => e.currentTarget.contentWindow?.postMessage({ f5tk: 1, type: "ping" }, window.location.origin)}
                src={BASE_PATH + src}
                title={label}
                allow="clipboard-write"
                className="block h-full w-full border-0"
              />
            ) : key === "start" ? (
              <StartPage deliver={deliver} onTour={() => void tourStep(0)} />
            ) : DEMO ? (
              <DemoOnly what={key === "protodiff" ? "ProtoDiff" : key === "realityreplay" ? "RealityReplay" : "LabForge AI"} />
            ) : key === "protodiff" ? (
              <ProtoDiff />
            ) : key === "realityreplay" ? (
              <RealityReplay />
            ) : (
              <LabForge deliver={deliver} />
            )}
          </div>
        ))}
        {children}
      </div>
      {tour !== null && <Tour step={tour} onStep={(i) => void tourStep(i)} onEnd={() => setTour(null)} />}
    </div>
  );
}

// The hosted demo has no server behind it, so LabForge says where to get a copy that has.
function DemoOnly({ what }: { what: string }) {
  return (
    <div className="mx-auto flex max-w-xl flex-col gap-3 px-6 py-16 text-slate-300">
      <h1 className="text-2xl font-bold text-white">{what} needs your own copy</h1>
      <p>{what === "ProtoDiff" ? "It sends probes from a server of yours to the systems you compare, so it runs on a computer of yours." : what === "RealityReplay" ? "It reads captures and builds mock servers with a backend of yours, so it runs on a computer of yours." : "It builds BIG-IP troubleshooting labs and talks to your hypervisor, so it runs on a computer of yours."} This page only has the tools that work in the browser.</p>
      <p>Download the project and run <code className="rounded bg-slate-800 px-1.5 py-0.5">./start.sh</code>. The labs can be solved without a hypervisor.</p>
      <p><a href={REPO} className="text-cyan-300 underline underline-offset-2 hover:text-cyan-100">F5 Toolkit on GitHub</a></p>
    </div>
  );
}

function NavLink({ t, current }: { t: Tool; current: boolean }) {
  const { Icon } = t;
  return (
    <Link
      href={t.href}
      aria-current={current ? "page" : undefined}
      className={`flex min-h-9 shrink-0 items-center gap-2 rounded-md px-3 text-sm font-medium transition focus-visible:outline-2 focus-visible:outline-cyan-500 ${current ? "bg-slate-700 text-white" : "text-slate-300 hover:bg-slate-800 hover:text-white"}`}
    >
      <Icon className="h-4 w-4" aria-hidden />
      <span className="sm:hidden">{t.short}</span>
      <span className="hidden sm:inline">{t.label}</span>
    </Link>
  );
}

// A group of tools: the button names the tool you are in, when it is in this group.
function GroupMenu({ label, tools, active, open, setOpen }: { label: string; tools: Tool[]; active: Tool | undefined; open: boolean; setOpen: (o: boolean) => void }) {
  const here = tools.find((t) => t.href === active?.href);
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const away = (e: PointerEvent) => { if (!box.current?.contains(e.target as Node)) setOpen(false); };
    const esc = (e: KeyboardEvent) => { if (e.key === "Escape") setOpen(false); };
    window.addEventListener("pointerdown", away);
    window.addEventListener("keydown", esc);
    return () => { window.removeEventListener("pointerdown", away); window.removeEventListener("keydown", esc); };
  }, [open, setOpen]);
  const Icon = here?.Icon;
  return (
    <div ref={box} className="relative shrink-0">
      <button
        type="button"
        aria-expanded={open}
        aria-haspopup="true"
        onClick={() => setOpen(!open)}
        className={`flex min-h-9 items-center gap-1.5 rounded-md px-3 text-sm font-medium transition focus-visible:outline-2 focus-visible:outline-cyan-500 ${here ? "bg-slate-700 text-white" : "text-slate-300 hover:bg-slate-800 hover:text-white"}`}
      >
        {Icon && <Icon className="h-4 w-4" aria-hidden />}
        {here ? <><span className="sm:hidden">{here.short}</span><span className="hidden sm:inline">{here.label}</span></> : label}
        <ChevronDown className="h-3.5 w-3.5 opacity-70" aria-hidden />
      </button>
      {open && (
        <div className="fixed z-50 mt-1 w-72 rounded-lg border border-slate-700 bg-slate-900 p-1 shadow-xl" role="menu" aria-label={label}>
          <p className="px-3 pt-1.5 pb-1 text-xs font-semibold tracking-wide text-slate-400 uppercase">{label}</p>
          {tools.map((t) => (
            <Link
              key={t.href}
              href={t.href}
              role="menuitem"
              onClick={() => setOpen(false)}
              aria-current={t.href === active?.href ? "page" : undefined}
              className={`flex items-start gap-2.5 rounded-md px-3 py-2 text-sm focus-visible:outline-2 focus-visible:outline-cyan-500 ${t.href === active?.href ? "bg-slate-700 text-white" : "text-slate-200 hover:bg-slate-800"}`}
            >
              <t.Icon className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" aria-hidden />
              <span><span className="block font-medium">{t.label}</span><span className="block text-xs text-slate-400">{t.about}</span></span>
            </Link>
          ))}
        </div>
      )}
    </div>
  );
}

// Cmd/Ctrl-K: type part of a tool's name or what it does, arrows to move, Enter to open.
function Palette({ tools, onClose, onPick }: { tools: readonly Tool[]; onClose: () => void; onPick: (t: Tool) => void }) {
  const [q, setQ] = useState("");
  const [i, setI] = useState(0);
  const words = q.toLowerCase().split(/\s+/).filter(Boolean);
  const group = (t: Tool) => GROUPS.find((g) => g.key === t.group)?.label ?? "";
  const list = tools.filter((t) => words.every((w) => `${t.label} ${t.short} ${t.about} ${group(t)} ${t.key} ${KEYWORDS[t.key] ?? ""}`.toLowerCase().includes(w)));
  const at = Math.min(i, Math.max(0, list.length - 1));
  const onKey = (e: React.KeyboardEvent) => {
    if (e.key === "ArrowDown") { e.preventDefault(); setI(Math.min(at + 1, list.length - 1)); }
    else if (e.key === "ArrowUp") { e.preventDefault(); setI(Math.max(at - 1, 0)); }
    else if (e.key === "Enter" && list[at]) onPick(list[at]);
    else if (e.key === "Escape") onClose();
  };
  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center bg-black/50 px-4 pt-[12vh]" onPointerDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div role="dialog" aria-modal="true" aria-label="Find a tool" className="w-full max-w-lg overflow-hidden rounded-xl border border-slate-700 bg-slate-900 shadow-2xl">
        <div className="flex items-center gap-2 border-b border-slate-800 px-3">
          <Search className="h-4 w-4 text-slate-400" aria-hidden />
          <input
            autoFocus
            value={q}
            onChange={(e) => { setQ(e.target.value); setI(0); }}
            onKeyDown={onKey}
            placeholder="Find a tool: ssl, failover, upgrade…"
            aria-label="Find a tool"
            aria-controls="palette-list"
            aria-activedescendant={list[at] ? `pal-${list[at].key}` : undefined}
            className="min-h-12 flex-1 bg-transparent text-base text-slate-100 outline-none placeholder:text-slate-400"
          />
        </div>
        <ul id="palette-list" role="listbox" className="max-h-[50vh] overflow-auto p-1">
          {list.map((t, k) => (
            <li key={t.href} id={`pal-${t.key}`} role="option" aria-selected={k === at}>
              <button type="button" onClick={() => onPick(t)} onPointerEnter={() => setI(k)} className={`flex w-full items-center gap-3 rounded-md px-3 py-2 text-left text-sm ${k === at ? "bg-slate-700 text-white" : "text-slate-200"}`}>
                <t.Icon className="h-4 w-4 shrink-0 text-cyan-400" aria-hidden />
                <span className="flex-1"><span className="font-medium">{t.label}</span> <span className="text-slate-400">· {t.about}</span></span>
                <span className="text-xs text-slate-400">{group(t)}</span>
              </button>
            </li>
          ))}
          {!list.length && <li className="px-3 py-4 text-sm text-slate-400">No tool matches.</li>}
        </ul>
      </div>
    </div>
  );
}

// "Remember on this device": off by default; what it keeps, and a way to forget it now.
function MemoryMenu({ open, setOpen, on, onToggle, onForget, hasShared }: { open: boolean; setOpen: (o: boolean) => void; on: boolean; onToggle: (on: boolean) => void; onForget: () => void; hasShared: boolean }) {
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const away = (e: PointerEvent) => { if (!box.current?.contains(e.target as Node)) setOpen(false); };
    const esc = (e: KeyboardEvent) => { if (e.key === "Escape") setOpen(false); };
    window.addEventListener("pointerdown", away);
    window.addEventListener("keydown", esc);
    return () => { window.removeEventListener("pointerdown", away); window.removeEventListener("keydown", esc); };
  }, [open, setOpen]);
  return (
    <div ref={box} className="relative shrink-0">
      <button
        type="button"
        aria-expanded={open}
        aria-haspopup="dialog"
        onClick={() => setOpen(!open)}
        className={`ml-1 grid min-h-9 min-w-9 place-items-center rounded-md border px-2 text-sm focus-visible:outline-2 focus-visible:outline-cyan-500 ${on ? "border-cyan-700 text-cyan-300" : "border-slate-700 text-slate-300 hover:bg-slate-800"}`}
      >
        <HardDrive className="h-4 w-4" aria-hidden />
        <span className="sr-only">Remember on this device: {on ? "on" : "off"}</span>
      </button>
      {open && (
        <div role="dialog" aria-label="Remember on this device" className="fixed right-3 z-50 mt-1 w-80 rounded-lg border border-slate-700 bg-slate-900 p-3 text-sm text-slate-200 shadow-xl">
          <label className="flex items-start gap-2.5">
            <input type="checkbox" checked={on} onChange={(e) => onToggle(e.target.checked)} className="mt-0.5 h-5 w-5" />
            <span><span className="block font-medium text-white">Remember on this device</span><span className="text-slate-400">Keeps the config shared between tabs in this browser, so a reload does not lose it. It is stored only here and never sent anywhere.</span></span>
          </label>
          <button type="button" onClick={() => { onForget(); setOpen(false); }} disabled={!on && !hasShared} className="mt-3 min-h-9 w-full rounded-md border border-slate-600 px-3 text-sm hover:bg-slate-800 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-cyan-500">
            Forget it now
          </button>
          <p className="mt-2 text-xs text-slate-400">On a shared computer, leave this off.</p>
        </div>
      )}
    </div>
  );
}

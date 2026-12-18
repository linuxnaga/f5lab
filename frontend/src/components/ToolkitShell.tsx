"use client";

import { Braces, FileCode, FlaskConical, GitCompare, Globe, House, Link2, Network, ScrollText, ServerCog, ShieldCheck, Workflow, X } from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";

import { LabForge } from "./LabForge";
import { StartPage, type Deliver } from "./StartPage";

const TOOLS = [
  { href: "/", key: "start", label: "Start", short: "Start", Icon: House, src: null },
  { href: "/labs", key: "labs", label: "LabForge AI", short: "Labs", Icon: FlaskConical, src: null },
  { href: "/apm", key: "apm", label: "APM visualizer", short: "APM", Icon: Workflow, src: "/tools/apm-visualizer.html" },
  { href: "/ltm", key: "ltm", label: "LTM viewer", short: "LTM", Icon: Network, src: "/tools/ltm-viewer.html" },
  { href: "/gtm", key: "gtm", label: "GTM viewer", short: "GTM", Icon: Globe, src: "/tools/gtm-viewer.html" },
  { href: "/waf", key: "waf", label: "WAF policy", short: "WAF", Icon: ShieldCheck, src: "/tools/waf-viewer.html" },
  { href: "/irule", key: "irule", label: "iRule analyzer", short: "iRule", Icon: FileCode, src: "/tools/irule-analyzer.html" },
  { href: "/diff", key: "diff", label: "Config diff", short: "Diff", Icon: GitCompare, src: "/tools/config-diff.html" },
  { href: "/as3", key: "as3", label: "AS3 converter", short: "AS3", Icon: Braces, src: "/tools/as3-converter.html" },
  { href: "/logs", key: "logs", label: "Log timeline", short: "Logs", Icon: ScrollText, src: "/tools/log-timeline.html" },
  { href: "/nginx", key: "nginx", label: "NginxLens", short: "Nginx", Icon: ServerCog, src: "/tools/nginxlens.html" },
] as const;

type Shared = { kind: string; text: string; name: string; from: string };
type BusMessage = { f5tk: 1; type: string; tool?: string; kind?: string; text?: string; name?: string; target?: string; from?: string; focus?: Record<string, unknown>; pair?: { name: string; text: string }[] };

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
  const pathname = usePathname();
  const router = useRouter();
  const active = TOOLS.find((t) => t.href === pathname);
  const [opened, setOpened] = useState<string[]>(active ? [active.href] : []);
  if (active && !opened.includes(active.href)) setOpened([...opened, active.href]);

  const frames = useRef(new Map<string, HTMLIFrameElement>()); // tool key -> frame
  const ready = useRef(new Set<string>());
  const shared = useRef(new Map<string, Shared>()); // kind -> latest
  const pending = useRef(new Map<string, BusMessage[]>());
  const [sharedLabel, setSharedLabel] = useState<Shared | null>(null);

  const send = useCallback((key: string, m: Omit<BusMessage, "f5tk">) => frames.current.get(key)?.contentWindow?.postMessage({ f5tk: 1, ...m }, window.location.origin), []);
  // Send now if the tool is listening, otherwise when it says hello.
  const queue = useCallback(
    (key: string, m: Omit<BusMessage, "f5tk">) => {
      if (ready.current.has(key)) setTimeout(() => send(key, m), 50);
      else pending.current.set(key, [...(pending.current.get(key) ?? []), { f5tk: 1, ...m }]);
    },
    [send],
  );
  const openTool = useCallback(
    (key: string) => {
      const tool = TOOLS.find((t) => t.key === key);
      if (!tool) return;
      setOpened((o) => (o.includes(tool.href) ? o : [...o, tool.href]));
      router.push(tool.href);
    },
    [router, setOpened],
  );

  useEffect(() => {
    const origin = window.location.origin;
    const onMessage = (e: MessageEvent) => {
      const d = e.data as BusMessage;
      if (e.origin !== origin || !d || d.f5tk !== 1) return;
      const from = [...frames.current].find(([, f]) => f.contentWindow === e.source)?.[0];
      if (!from) return;
      if (d.type === "hello") {
        ready.current.add(from);
        for (const s of shared.current.values()) if (s.from !== from) send(from, { type: "shared", ...s });
        for (const m of pending.current.get(from) ?? []) send(from, m);
        pending.current.delete(from);
      } else if (d.type === "share" && typeof d.text === "string" && d.kind) {
        const s: Shared = { kind: d.kind, text: d.text, name: d.name || "", from };
        shared.current.set(d.kind, s);
        setSharedLabel(s);
        for (const k of ready.current) if (k !== from) send(k, { type: "shared", ...s });
      } else if (d.type === "open" && d.target) {
        const tool = TOOLS.find((t) => t.key === d.target && t.src);
        if (!tool) return;
        queue(tool.key, { type: "focus", from, focus: d.focus ?? {} });
        openTool(tool.key);
      }
    };
    window.addEventListener("message", onMessage);
    // A frame that loaded before this listener existed said hello to nobody: ask again.
    for (const key of frames.current.keys()) send(key, { type: "ping" });
    return () => window.removeEventListener("message", onMessage);
  }, [send, queue, openTool]);

  // The Start page opens files in a tool. A config also becomes the shared one, so other tabs are offered it.
  const deliver: Deliver = useCallback(
    (key, payload) => {
      if (payload.share && payload.text) {
        const s: Shared = { kind: "config", text: payload.text, name: payload.name || "", from: "start" };
        shared.current.set("config", s);
        setSharedLabel(s);
        for (const k of ready.current) if (k !== key) send(k, { type: "shared", ...s });
      }
      queue(key, { type: "load", text: payload.text, name: payload.name, pair: payload.pair });
      openTool(key);
    },
    [send, queue, openTool],
  );

  const clearShared = () => {
    shared.current.clear();
    setSharedLabel(null);
  };
  const fromLabel = sharedLabel ? TOOLS.find((t) => t.key === sharedLabel.from)?.label : "";

  return (
    <div className="flex h-full flex-col text-slate-100">
      <nav aria-label="Tools" className="flex shrink-0 items-center gap-1 overflow-x-auto border-b border-slate-800 bg-slate-900 px-3 py-1.5">
        <span className="mr-3 hidden text-sm font-bold tracking-tight sm:inline">F5 Toolkit</span>
        {TOOLS.map(({ href, label, short, Icon }) => (
          <Link
            key={href}
            href={href}
            aria-current={active?.href === href ? "page" : undefined}
            className={`flex min-h-9 shrink-0 items-center gap-2 rounded-md px-3 text-sm font-medium transition focus-visible:outline-2 focus-visible:outline-cyan-500 ${
              active?.href === href ? "bg-slate-700 text-white" : "text-slate-300 hover:bg-slate-800 hover:text-white"
            }`}
          >
            <Icon className="h-4 w-4" aria-hidden />
            <span className="sm:hidden">{short}</span>
            <span className="hidden sm:inline">{label}</span>
          </Link>
        ))}
        {sharedLabel && (
          <span
            className="ml-auto flex shrink-0 items-center gap-1.5 rounded-full border border-slate-700 py-0.5 pr-1 pl-2.5 text-xs text-slate-300"
            title="Tabs that can read this config are offered it. It stays in this page only."
          >
            <Link2 className="h-3.5 w-3.5" aria-hidden />
            <span>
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
                src={src}
                title={label}
                allow="clipboard-write"
                className="block h-full w-full border-0"
              />
            ) : key === "start" ? (
              <StartPage deliver={deliver} />
            ) : (
              <LabForge />
            )}
          </div>
        ))}
        {children}
      </div>
    </div>
  );
}

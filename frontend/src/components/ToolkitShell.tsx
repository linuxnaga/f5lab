"use client";

import { BrickWall, Braces, CircleArrowUp, Combine, Eraser, FileBadge, FileCode, FlaskConical, GitCompare, Globe, HeartPulse, House, Link2, Network, ScrollText, ServerCog, Route, ShieldCheck, Waypoints, Workflow, Wrench, X } from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";

import { createHub, type BusMessage, type Shared } from "@/lib/hub";

import { LabForge } from "./LabForge";
import { StartPage, type Deliver } from "./StartPage";

const TOOLS = [
  { href: "/", key: "start", label: "Start", short: "Start", Icon: House, src: null },
  { href: "/health", key: "health", label: "Health report", short: "Health", Icon: HeartPulse, src: "/tools/health-report.html" },
  { href: "/labs", key: "labs", label: "LabForge AI", short: "Labs", Icon: FlaskConical, src: null },
  { href: "/apm", key: "apm", label: "APM visualizer", short: "APM", Icon: Workflow, src: "/tools/apm-visualizer.html" },
  { href: "/ltm", key: "ltm", label: "LTM viewer", short: "LTM", Icon: Network, src: "/tools/ltm-viewer.html" },
  { href: "/gtm", key: "gtm", label: "GTM viewer", short: "GTM", Icon: Globe, src: "/tools/gtm-viewer.html" },
  { href: "/net", key: "net", label: "Network view", short: "Network", Icon: Waypoints, src: "/tools/network-view.html" },
  { href: "/afm", key: "afm", label: "Firewall (AFM)", short: "AFM", Icon: BrickWall, src: "/tools/firewall-viewer.html" },
  { href: "/path", key: "path", label: "Path tracer", short: "Path", Icon: Route, src: "/tools/path-tracer.html" },
  { href: "/ha", key: "ha", label: "HA pair check", short: "HA", Icon: Combine, src: "/tools/ha-check.html" },
  { href: "/waf", key: "waf", label: "WAF policy", short: "WAF", Icon: ShieldCheck, src: "/tools/waf-viewer.html" },
  { href: "/ssl", key: "ssl", label: "SSL report", short: "SSL", Icon: FileBadge, src: "/tools/ssl-report.html" },
  { href: "/irule", key: "irule", label: "iRule analyzer", short: "iRule", Icon: FileCode, src: "/tools/irule-analyzer.html" },
  { href: "/diff", key: "diff", label: "Config diff", short: "Diff", Icon: GitCompare, src: "/tools/config-diff.html" },
  { href: "/upgrade", key: "upgrade", label: "Upgrade readiness", short: "Upgrade", Icon: CircleArrowUp, src: "/tools/upgrade-check.html" },
  { href: "/fix", key: "fix", label: "Fix commands", short: "Fix", Icon: Wrench, src: "/tools/fix-script.html" },
  { href: "/sanitize", key: "sanitize", label: "Sanitizer", short: "Sanitize", Icon: Eraser, src: "/tools/sanitizer.html" },
  { href: "/as3", key: "as3", label: "AS3 converter", short: "AS3", Icon: Braces, src: "/tools/as3-converter.html" },
  { href: "/logs", key: "logs", label: "Log timeline", short: "Logs", Icon: ScrollText, src: "/tools/log-timeline.html" },
  { href: "/nginx", key: "nginx", label: "NginxLens", short: "Nginx", Icon: ServerCog, src: "/tools/nginxlens.html" },
] as const;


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
  const [sharedLabel, setSharedLabel] = useState<Shared | null>(null);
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
      onShared: setSharedLabel,
      canOpen: (key) => TOOLS.some((t) => t.key === key && t.src),
    });
    hubRef.current = hub;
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
  const clearShared = () => hubRef.current?.clear();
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

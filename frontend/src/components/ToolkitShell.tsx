"use client";

import { Braces, FlaskConical, GitCompare, Globe, Network, ScrollText, ServerCog, ShieldCheck, Workflow } from "lucide-react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useState, type ReactNode } from "react";

import { LabForge } from "./LabForge";

const TOOLS = [
  { href: "/", label: "LabForge AI", short: "Labs", Icon: FlaskConical, src: null },
  { href: "/apm", label: "APM visualizer", short: "APM", Icon: Workflow, src: "/tools/apm-visualizer.html" },
  { href: "/ltm", label: "LTM viewer", short: "LTM", Icon: Network, src: "/tools/ltm-viewer.html" },
  { href: "/gtm", label: "GTM viewer", short: "GTM", Icon: Globe, src: "/tools/gtm-viewer.html" },
  { href: "/waf", label: "WAF policy", short: "WAF", Icon: ShieldCheck, src: "/tools/waf-viewer.html" },
  { href: "/diff", label: "Config diff", short: "Diff", Icon: GitCompare, src: "/tools/config-diff.html" },
  { href: "/as3", label: "AS3 converter", short: "AS3", Icon: Braces, src: "/tools/as3-converter.html" },
  { href: "/logs", label: "Log timeline", short: "Logs", Icon: ScrollText, src: "/tools/log-timeline.html" },
  { href: "/nginx", label: "NginxLens", short: "Nginx", Icon: ServerCog, src: "/tools/nginxlens.html" },
] as const;

/**
 * Navigation plus the tools themselves. A tool mounts on first visit and then stays mounted:
 * page-level state preservation would tear down effects on every tab switch, which closes
 * BIG-IP console sockets and stops deployment polling. Inactive tools are `invisible` rather
 * than `display: none` so the terminal and the diagram canvases keep their size and scroll.
 */
export function ToolkitShell({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const active = TOOLS.find((t) => t.href === pathname);
  const [opened, setOpened] = useState<string[]>(active ? [active.href] : []);
  if (active && !opened.includes(active.href)) setOpened([...opened, active.href]);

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
      </nav>
      <div className="relative min-h-0 flex-1">
        {TOOLS.filter((t) => opened.includes(t.href)).map(({ href, label, src }) => (
          <div key={href} className={`absolute inset-0 overflow-auto ${active?.href === href ? "" : "invisible"}`}>
            {src ? <iframe src={src} title={label} allow="clipboard-write" className="block h-full w-full border-0" /> : <LabForge />}
          </div>
        ))}
        {children}
      </div>
    </div>
  );
}

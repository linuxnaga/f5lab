"use client";

import "@xterm/xterm/css/xterm.css";

import { FitAddon } from "@xterm/addon-fit";
import { Terminal } from "@xterm/xterm";
import { useEffect, useRef, useState } from "react";

import { wsUrl } from "@/lib/api";

export default function WebTerminal({ labId, node }: { labId: string; node: string }) {
  const containerRef = useRef<HTMLDivElement>(null);
  const [status, setStatus] = useState<"connecting" | "open" | "closed">("connecting");

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;
    const term = new Terminal({
      cursorBlink: true,
      fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
      fontSize: 13,
      theme: { background: "#020617", foreground: "#e2e8f0", cursor: "#f43f5e", selectionBackground: "#334155" },
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(container);
    fit.fit();

    const socket = new WebSocket(wsUrl(`/ws/labs/${encodeURIComponent(labId)}/console?node=${encodeURIComponent(node)}`));
    const sendResize = () => {
      if (socket.readyState === WebSocket.OPEN) socket.send(JSON.stringify({ type: "resize", cols: term.cols, rows: term.rows }));
    };
    socket.onopen = () => {
      setStatus("open");
      sendResize();
    };
    socket.onmessage = (event) => term.write(typeof event.data === "string" ? event.data : "");
    socket.onclose = () => setStatus("closed");
    socket.onerror = () => term.write("\r\n\x1b[31mWebSocket error: is the LabForge API reachable?\x1b[0m\r\n");
    const input = term.onData((data) => {
      if (socket.readyState === WebSocket.OPEN) socket.send(JSON.stringify({ type: "input", data }));
    });
    const observer = new ResizeObserver(() => {
      fit.fit();
      sendResize();
    });
    observer.observe(container);

    return () => {
      observer.disconnect();
      input.dispose();
      socket.close();
      term.dispose();
    };
  }, [labId, node]);

  return (
    <div className="relative">
      <span
        className={`absolute right-2 top-2 z-10 rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase ${
          status === "open" ? "bg-emerald-900/70 text-emerald-200" : status === "connecting" ? "bg-amber-900/70 text-amber-200" : "bg-slate-800 text-slate-400"
        }`}
      >
        {status}
      </span>
      <div ref={containerRef} className="h-80 w-full overflow-hidden rounded-lg border border-slate-800 bg-slate-950 p-2" />
    </div>
  );
}

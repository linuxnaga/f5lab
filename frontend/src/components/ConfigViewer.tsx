"use client";

import { Check, Copy, FileCode2 } from "lucide-react";
import { useState } from "react";

import { Panel } from "./Panel";

export function ConfigViewer({ files }: { files: Record<string, string> }) {
  const names = Object.keys(files);
  const [active, setActive] = useState(names[0] ?? "");
  const [copied, setCopied] = useState(false);
  const current = files[active] ?? files[names[0]] ?? "";
  const activeName = files[active] !== undefined ? active : names[0];

  const copy = async () => {
    await navigator.clipboard.writeText(current);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  return (
    <Panel
      title="Generated Config"
      icon={<FileCode2 className="h-4 w-4 text-cyan-400" />}
      actions={
        <button type="button" onClick={copy} className="flex items-center gap-1 text-xs text-slate-400 hover:text-slate-100">
          {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
          {copied ? "Copied" : "Copy"}
        </button>
      }
    >
      <div role="tablist" className="mb-3 flex flex-wrap gap-1 border-b border-slate-800">
        {names.map((name) => (
          <button
            key={name}
            role="tab"
            aria-selected={name === activeName}
            type="button"
            onClick={() => setActive(name)}
            className={`-mb-px border-b-2 px-3 py-1.5 font-mono text-xs ${
              name === activeName ? "border-rose-500 text-rose-200" : "border-transparent text-slate-400 hover:text-slate-200"
            }`}
          >
            {name}
          </button>
        ))}
      </div>
      <pre tabIndex={0} aria-label="File contents" className="max-h-[420px] overflow-auto rounded-lg bg-slate-950 p-3 font-mono text-[11.5px] leading-relaxed text-slate-200">
        <code>{current}</code>
      </pre>
    </Panel>
  );
}

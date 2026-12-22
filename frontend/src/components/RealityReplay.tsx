"use client";

import { AlertTriangle, Loader2 } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";

import { AccountGate } from "@/components/Account";
import { API_BASE, ApiError, realityreplayApi } from "@/lib/api";

/*
 * RealityReplay in the toolkit. The page itself is RealityReplay's own Studio, served by the backend, so there is
 * one copy of it. A frame cannot say why it stayed empty, so the backend is asked first.
 */
export function RealityReplay() {
  return <AccountGate>{(me) => (me?.may_deploy === false ? <Notice title="RealityReplay is for teachers here"><p>Reading captures takes work on the shared server, so with logins on only teachers can use this tab.</p></Notice> : <Studio />)}</AccountGate>;
}

const code = "rounded bg-slate-800 px-1.5 py-0.5";

function Studio() {
  const [state, setState] = useState<"wait" | "ready" | "old" | "down">("wait");
  const [why, setWhy] = useState("");
  useEffect(() => {
    realityreplayApi.info().then(() => setState("ready"), (e) => {
      setWhy(e instanceof Error ? e.message : String(e));
      setState(e instanceof ApiError && e.status === 404 ? "old" : "down");
    });
  }, []);
  if (state === "wait") return <p className="flex min-h-full items-center justify-center gap-2 bg-slate-950 p-8 text-sm text-slate-300"><Loader2 className="h-4 w-4 animate-spin" aria-hidden /> Connecting to the backend…</p>;
  if (state === "old") {
    return (
      <Notice title="Restart the backend for RealityReplay">
        <p>The backend at <code className={code}>{API_BASE}</code> answers, but it was started before RealityReplay was added.</p>
        <p>Stop it and start it again: <code className={code}>./start.sh</code>, <code className={code}>docker compose up --build</code>, or your own uvicorn command in <code className={code}>backend/</code>. Then reload this tab.</p>
      </Notice>
    );
  }
  if (state === "down") {
    return (
      <Notice title="RealityReplay needs the backend">
        <p>Captures are read by the toolkit&apos;s backend. It could not be used at <code className={code}>{API_BASE}</code>.</p>
        <p className="text-sm text-slate-400">{why}</p>
        <p>Start the toolkit with <code className={code}>./start.sh</code> or <code className={code}>docker compose up</code>, then reload this tab.</p>
      </Notice>
    );
  }
  // The backend shows the page only to a toolkit address, which it learns from the referrer.
  return <iframe src={realityreplayApi.studioUrl} title="RealityReplay" allow="clipboard-write" referrerPolicy="origin" className="block h-full w-full border-0" />;
}

function Notice({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="mx-auto flex max-w-xl flex-col gap-3 px-6 py-16 text-slate-300">
      <h1 className="flex items-center gap-2 text-2xl font-bold text-white"><AlertTriangle className="h-6 w-6 shrink-0 text-amber-400" aria-hidden /> {title}</h1>
      {children}
    </div>
  );
}

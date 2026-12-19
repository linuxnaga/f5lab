"use client";

import { KeyRound, Loader2, LogOut, User, Users } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";

import { api, onLoggedOut, type Me } from "@/lib/api";
import { Panel } from "./Panel";

const input = "mt-1 w-full rounded-md border border-slate-600 bg-slate-950 px-3 py-2 text-sm text-slate-100";
const main = "flex min-h-9 items-center justify-center gap-2 rounded-md bg-rose-700 px-4 text-sm font-semibold text-white hover:bg-rose-800 disabled:opacity-50";
const quiet = "rounded-md border border-slate-600 px-3 py-1 text-sm text-slate-100 hover:bg-slate-800 disabled:opacity-50";
const said = (e: unknown) => (e instanceof Error ? e.message : String(e));

/** Shows LabForge, or first a login when the server asks for one. The server decides; this only shows it. */
export function AccountGate({ children }: { children: (me: Me | null, setMe: (me: Me | null) => void) => ReactNode }) {
  const [state, setState] = useState<"wait" | "open" | "login">("wait");
  const [me, setMe] = useState<Me | null>(null);
  useEffect(() => {
    api.health().then(async (h) => {
      if (!h.login) { setState("open"); return; }
      setMe(await api.me());
      setState("login");
    }).catch(() => setState("open")); // no backend: the page says so itself
    return onLoggedOut(() => setMe(null));
  }, []);
  if (state === "wait") return <p className="flex min-h-full items-center justify-center gap-2 bg-slate-950 p-8 text-sm text-slate-300"><Loader2 className="h-4 w-4 animate-spin" aria-hidden /> Connecting to the backend…</p>;
  if (state === "open") return children(null, setMe);
  if (!me) return <Centered title="Log in to LabForge"><LoginForm onDone={setMe} /></Centered>;
  if (me.must_change) return <Centered title={`Welcome, ${me.name}`}><PasswordForm onDone={setMe} first /></Centered>;
  return <div key={me.name} className="h-full">{children(me, setMe)}</div>;
}

function Centered({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="flex min-h-full items-center justify-center bg-slate-950 p-6 text-slate-100">
      <div className="w-full max-w-sm rounded-xl border border-slate-700 bg-slate-900 p-6"><h1 className="mb-4 text-lg font-bold">{title}</h1>{children}</div>
    </div>
  );
}

function LoginForm({ onDone }: { onDone: (me: Me) => void }) {
  const [name, setName] = useState(""), [password, setPassword] = useState(""), [busy, setBusy] = useState(false), [error, setError] = useState("");
  return (
    <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); setBusy(true); setError(""); api.login(name, password).then(onDone, (x) => { setError(said(x)); setPassword(""); }).finally(() => setBusy(false)); }}>
      <label className="block text-sm text-slate-300">Name<input className={input} required maxLength={80} autoComplete="username" value={name} onChange={(e) => setName(e.target.value)} /></label>
      <label className="block text-sm text-slate-300">Password<input className={input} required type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} /></label>
      {error && <p role="alert" className="text-sm text-rose-300">{error}</p>}
      <button type="submit" disabled={busy} className={main}>{busy ? "Logging in…" : "Log in"}</button>
      <p className="text-xs text-slate-400">No account yet, or forgot the password? Ask your teacher.</p>
    </form>
  );
}

function PasswordForm({ onDone, first }: { onDone: (me: Me) => void; first?: boolean }) {
  const [old, setOld] = useState(""), [next, setNext] = useState(""), [again, setAgain] = useState(""), [error, setError] = useState("");
  const submit = () => {
    if (next !== again) { setError("The two new passwords are not the same."); return; }
    setError("");
    api.changePassword(old, next).then(onDone, (x) => setError(said(x)));
  };
  return (
    <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); submit(); }}>
      {first && <p className="text-sm text-slate-300">Choose a password of your own before you start.</p>}
      <label className="block text-sm text-slate-300">{first ? "The password you were given" : "Password now"}<input className={input} required type="password" autoComplete="current-password" value={old} onChange={(e) => setOld(e.target.value)} /></label>
      <label className="block text-sm text-slate-300">New password (10 characters or more)<input className={input} required minLength={10} maxLength={200} type="password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} /></label>
      <label className="block text-sm text-slate-300">New password again<input className={input} required type="password" autoComplete="new-password" value={again} onChange={(e) => setAgain(e.target.value)} /></label>
      {error && <p role="alert" className="text-sm text-rose-300">{error}</p>}
      <button type="submit" className={main}>Save</button>
    </form>
  );
}

/** Who is logged in, with a way to change the password and to log out. */
export function AccountMenu({ me, onChange }: { me: Me; onChange: (me: Me | null) => void }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="relative" onKeyDown={(e) => { if (e.key === "Escape") setOpen(false); }}>
      <span className="flex items-center gap-1">
        <span className="flex items-center gap-1 rounded-full bg-slate-800 px-2.5 py-1 text-slate-200"><User className="h-3.5 w-3.5" aria-hidden /> {me.name} ({me.role})</span>
        <button type="button" aria-label="Change password" aria-expanded={open} title="Change password" onClick={() => setOpen(!open)} className="grid h-8 w-8 place-items-center rounded-full text-slate-200 hover:bg-slate-700"><KeyRound className="h-3.5 w-3.5" aria-hidden /></button>
        <button type="button" aria-label="Log out" title="Log out" onClick={() => void api.logout().finally(() => onChange(null))} className="grid h-8 w-8 place-items-center rounded-full text-slate-200 hover:bg-slate-700"><LogOut className="h-3.5 w-3.5" aria-hidden /></button>
      </span>
      {open && <div className="absolute right-0 z-30 mt-2 w-72 rounded-lg border border-slate-600 bg-slate-900 p-4 shadow-xl"><PasswordForm onDone={(m) => { onChange(m); setOpen(false); }} /></div>}
    </div>
  );
}

/** For teachers: who may log in. */
export function PeoplePanel({ me }: { me: Me }) {
  const [list, setList] = useState<Me[]>([]), [name, setName] = useState(""), [role, setRole] = useState<Me["role"]>("learner");
  const [made, setMade] = useState<{ name: string; password: string } | null>(null), [error, setError] = useState(""), [sure, setSure] = useState("");
  const load = () => api.users().then(setList, (e) => setError(said(e)));
  useEffect(() => { void api.users().then(setList, (e) => setError(said(e))); }, []);
  const act = (p: Promise<unknown>) => { setError(""); setSure(""); setMade(null); p.then((r) => { if (r && typeof r === "object" && "password" in r) setMade(r as { name: string; password: string }); void load(); }, (e) => setError(said(e))); };
  return (
    <Panel title="Accounts" icon={<Users className="h-4 w-4 text-cyan-400" aria-hidden />}>
      <form className="flex flex-wrap items-end gap-3" onSubmit={(e) => { e.preventDefault(); act(api.addUser(name, role)); setName(""); }}>
        <label className="min-w-0 flex-1 basis-40 text-sm text-slate-300">New account<input className={input} required maxLength={40} autoComplete="off" value={name} onChange={(e) => setName(e.target.value)} /></label>
        <label className="text-sm text-slate-300">Role<select className={input} value={role} onChange={(e) => setRole(e.target.value as Me["role"])}><option value="learner">Learner</option><option value="teacher">Teacher</option></select></label>
        <button type="submit" className={main}>Add</button>
      </form>
      <div aria-live="polite">
        {made && <p className="mt-3 rounded-lg border border-amber-700 bg-amber-950/30 p-3 text-sm text-amber-100">The password for <b>{made.name}</b> is <code className="select-all rounded bg-slate-950 px-1.5 py-0.5">{made.password}</code>. It is shown only now. At the first login, LabForge asks for a new one.</p>}
        {error && <p className="mt-3 text-sm text-rose-300">{error}</p>}
      </div>
      <ul className="mt-4 divide-y divide-slate-800">
        {list.map((u) => (
          <li key={u.name} className="flex flex-wrap items-center gap-2 py-2 text-sm text-slate-200">
            <span className="min-w-0 flex-1 break-words">{u.name} <span className="text-slate-400">{u.role}{u.must_change ? ", has not logged in yet" : ""}</span></span>
            {u.name !== me.name && <>
              <button type="button" className={quiet} onClick={() => act(api.resetUser(u.name))}>New password<span className="sr-only"> for {u.name}</span></button>
              <button type="button" className={quiet} onClick={() => (sure === u.name ? act(api.removeUser(u.name)) : setSure(u.name))}>{sure === u.name ? "Really remove" : "Remove"}<span className="sr-only"> {u.name}</span></button>
            </>}
          </li>
        ))}
      </ul>
      <p className="mt-2 text-xs text-slate-400">Removing an account keeps that person&apos;s labs and scores in the class report.</p>
    </Panel>
  );
}

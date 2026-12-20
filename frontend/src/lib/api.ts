import type {
  CatalogResponse,
  DeploymentState,
  HypervisorConnection,
  LabPayload,
  Meta,
  PreflightResult,
  VerificationReport,
  Module,
  Difficulty,
  Provider,
  ClassAssignment,
  ClassRow,
  Debrief,
  DiagnosisResult,
  Exam,
  Explanation,
  IncidentPreview,
  LabRow,
  LearningPaths,
  Llm,
  MyAssignment,
  OwnVirtual,
  Practice,
  Progress,
  Review,
  TutorTurn,
} from "./types";

import { learnerName } from "./learner";

export const API_PORT = 8005;

/**
 * Backend base URL. NEXT_PUBLIC_API_BASE wins when set (it is inlined at build time, so restart
 * `npm run dev` or rebuild after changing it). Otherwise the browser talks to port 8005 on the
 * same host that served the UI, which also works when the UI is opened by LAN IP.
 */
function resolveApiBase(): string {
  const configured = process.env.NEXT_PUBLIC_API_BASE?.trim();
  if (configured) return configured.replace(/\/$/, "");
  if (typeof window !== "undefined") return `${window.location.protocol}//${window.location.hostname}:${API_PORT}`;
  return `http://localhost:${API_PORT}`;
}

export const API_BASE = resolveApiBase();

export function wsUrl(path: string): string {
  return API_BASE.replace(/^http/, "ws") + path;
}

export class ApiError extends Error {
  constructor(
    message: string,
    public status: number,
    public detail: unknown,
  ) {
    super(message);
  }
}

function describe(detail: unknown): string {
  if (typeof detail === "string") return detail;
  if (detail && typeof detail === "object" && "message" in detail) return String((detail as { message: unknown }).message);
  if (Array.isArray(detail)) return detail.map((d) => (d && typeof d === "object" && "msg" in d ? String(d.msg) : String(d))).join("; ");
  return "Request failed";
}

export type Me = { name: string; role: "teacher" | "learner"; must_change: boolean; may_deploy: boolean; created_at: string };

// Set from /api/health. Only a server with logins gets the cookie: one that allows any origin could not accept it.
let loginOn = false;
const loggedOut = new Set<() => void>();
export function onLoggedOut(f: () => void): () => void {
  loggedOut.add(f);
  return () => { loggedOut.delete(f); };
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  // Only send a JSON content type when there is a body: a plain GET then needs no CORS preflight.
  const learner = learnerName();
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    ...(loginOn ? { credentials: "include" as const } : {}),
    headers: { ...(learner ? { "X-Learner": encodeURIComponent(learner) } : {}), ...(init?.body ? { "Content-Type": "application/json" } : {}), ...(init?.headers ?? {}) },
  });
  if (!res.ok) {
    let detail: unknown = res.statusText;
    try {
      detail = (await res.json()).detail;
    } catch {
      /* body was not JSON */
    }
    if (res.status === 401 && loginOn && !path.startsWith("/api/auth/login")) loggedOut.forEach((f) => f()); // the session has ended
    throw new ApiError(describe(detail), res.status, detail);
  }
  return (await res.json()) as T;
}

/** Drop empty strings so optional backend fields keep their defaults. */
function clean(conn: HypervisorConnection): HypervisorConnection {
  return Object.fromEntries(
    Object.entries(conn).filter(([, v]) => v !== "" && v !== undefined && v !== null),
  ) as unknown as HypervisorConnection;
}

export type Snapshots = { recording: boolean; interval_minutes: number | null; last_error: string; items: { name: string; size: number }[] };

export const api = {
  meta: () => request<Meta>("/api/meta"),
  health: async () => {
    const h = await request<{ status: string; llm: Llm; llm_default?: keyof Llm | null; ask_config?: boolean; login?: boolean }>("/api/health");
    loginOn = h.login === true;
    return h;
  },
  me: () => request<Me | null>("/api/auth/me"),
  login: (name: string, password: string) => request<Me>("/api/auth/login", { method: "POST", body: JSON.stringify({ name, password }) }),
  logout: () => request<{ ok: boolean }>("/api/auth/logout", { method: "POST" }),
  changePassword: (old: string, next: string) => request<Me>("/api/auth/password", { method: "POST", body: JSON.stringify({ old, new: next }) }),
  users: () => request<Me[]>("/api/auth/users"),
  addUser: (name: string, role: Me["role"]) => request<{ name: string; password: string }>("/api/auth/users", { method: "POST", body: JSON.stringify({ name, role }) }),
  resetUser: (name: string) => request<{ name: string; password: string }>("/api/auth/users/reset", { method: "POST", body: JSON.stringify({ name }) }),
  removeUser: (name: string) => request<{ deleted: boolean }>("/api/auth/users/remove", { method: "POST", body: JSON.stringify({ name }) }),
  askConfig: (body: { question: string; config: string; findings: string; history: { question: string; answer: string }[] }) =>
    request<{ answer: string; evidence: string[]; commands: string[]; unsure: string }>("/api/ask-config", { method: "POST", body: JSON.stringify(body) }),
  generate: (body: {
    module: Module;
    difficulty: Difficulty;
    custom_scenario_prompt: string;
    tmos_version: string;
    provider: Provider;
    scenario_key?: string;
  }) => request<LabPayload>("/api/labs/generate", { method: "POST", body: JSON.stringify(body) }),
  scenarios: () => request<CatalogResponse>("/api/scenarios"),
  lab: (id: string) => request<LabPayload>(`/api/labs/${id}`),
  artifacts: (id: string) => request<Record<string, string>>(`/api/labs/${id}/artifacts`),
  preflight: (connection: HypervisorConnection, labId?: string) =>
    request<PreflightResult>("/api/hypervisors/preflight", {
      method: "POST",
      body: JSON.stringify({ connection: clean(connection), ...(labId ? { lab_id: labId } : {}) }),
    }),
  deploy: (id: string, connection: HypervisorConnection) =>
    request<LabPayload>(`/api/labs/${id}/deploy`, {
      method: "POST",
      body: JSON.stringify({ connection: clean(connection) }),
    }),
  deployment: (id: string) =>
    request<{ deployment: DeploymentState | null; connected: boolean }>(`/api/labs/${id}/deployment`),
  nextHint: (id: string) => request<{ hints: string[]; total: number }>(`/api/labs/${id}/hints/next`, { method: "POST" }),
  solution: (id: string) => request<LabPayload>(`/api/labs/${id}/solution`, { method: "POST" }),
  verify: (id: string) => request<VerificationReport>(`/api/labs/${id}/verify`, { method: "POST" }),
  /** The deployed lab BIG-IP's config (tmsh list) and live state (tmsh show), for the toolkit tabs. */
  bigipConfig: (id: string) => request<{ node: string; config: string; state: string }>(`/api/labs/${id}/bigip-config`),
  bigipConfigs: (id: string) => request<{ boxes: { node: string; config: string; state: string }[] }>(`/api/labs/${id}/bigip-configs`),
  snapshots: (id: string) => request<Snapshots>(`/api/labs/${id}/snapshots`),
  snapshotsStart: (id: string, minutes: number) => request<Snapshots>(`/api/labs/${id}/snapshots`, { method: "POST", body: JSON.stringify({ interval_minutes: minutes }) }),
  snapshotsStop: (id: string) => request<Snapshots>(`/api/labs/${id}/snapshots/stop`, { method: "POST" }),
  snapshotNow: (id: string) => request<Snapshots & { saved: boolean }>(`/api/labs/${id}/snapshots/now`, { method: "POST" }),
  snapshotText: async (id: string, name: string) => {
    const res = await fetch(`${API_BASE}/api/labs/${id}/snapshots/${encodeURIComponent(name)}`, loginOn ? { credentials: "include" } : undefined);
    if (!res.ok) throw new Error(`snapshot ${name}: HTTP ${res.status}`);
    return res.text();
  },
  teardown: (id: string) => request<LabPayload>(`/api/labs/${id}/teardown`, { method: "POST" }),
  console: (id: string, node: string, command: string) =>
    request<{ prompt: string; output: string }>(`/api/labs/${id}/console`, { method: "POST", body: JSON.stringify({ node, command }) }),
  tutor: (id: string, text: string) => request<{ reply: string; left: number; lab: LabPayload }>(`/api/labs/${id}/tutor`, { method: "POST", body: JSON.stringify({ text }) }),
  tutorHistory: (id: string) => request<TutorTurn[]>(`/api/labs/${id}/tutor`),
  explain: (id: string, text: string) => request<Explanation>(`/api/labs/${id}/explain`, { method: "POST", body: JSON.stringify({ text }) }),
  debrief: (id: string) => request<Debrief>(`/api/labs/${id}/debrief`, { method: "POST" }),
  keep: (id: string) => request<{ key: string; title: string }>(`/api/labs/${id}/keep`, { method: "POST" }),
  forget: (key: string) => request<{ deleted: boolean }>(`/api/catalog/${key}`, { method: "DELETE" }),
  incidentPreview: (text: string, also: string[]) => request<IncidentPreview>("/api/labs/from-incident/preview", { method: "POST", body: JSON.stringify({ text, also }) }),
  labFromIncident: (body: { text: string; also: string[]; module: Module; difficulty: Difficulty; tmos_version: string; provider: Provider }) =>
    request<LabPayload>("/api/labs/from-incident", { method: "POST", body: JSON.stringify(body) }),
  paths: () => request<LearningPaths>("/api/paths"),
  learners: () => request<string[]>("/api/learners"),
  classReport: () => request<ClassRow[]>("/api/class"),
  assignments: () => request<MyAssignment[]>("/api/assignments"),
  openAssignedLab: (id: string, number: number) => request<LabPayload>(`/api/assignments/${id}/labs/${number}`, { method: "POST" }),
  openAssignedExam: (id: string) => request<Exam>(`/api/assignments/${id}/exam`, { method: "POST" }),
  classAssignments: () => request<{ learners: string[]; assignments: ClassAssignment[] }>("/api/class/assignments"),
  addAssignment: (body: { title: string; note: string; kind: "labs" | "exam"; due_at: string; minutes: number; learners: string[]; keys?: string[]; module?: Module; difficulty?: Difficulty; count?: number }) =>
    request<ClassAssignment>("/api/class/assignments", { method: "POST", body: JSON.stringify(body) }),
  moveDue: (id: string, due_at: string) => request<ClassAssignment>(`/api/class/assignments/${id}/due`, { method: "POST", body: JSON.stringify({ due_at }) }),
  deleteAssignment: (id: string) => request<{ deleted: boolean }>(`/api/class/assignments/${id}`, { method: "DELETE" }),
  importLab: (file: string) => request<LabPayload>("/api/labs/import", { method: "POST", body: JSON.stringify({ file }) }),
  shareUrl: (id: string) => `${API_BASE}/api/labs/${id}/export`,
  labs: () => request<LabRow[]>("/api/labs"),
  deleteLab: (id: string) => request<{ deleted: boolean }>(`/api/labs/${id}`, { method: "DELETE" }),
  reconnect: (id: string, connection: HypervisorConnection) =>
    request<LabPayload>(`/api/labs/${id}/reconnect`, { method: "POST", body: JSON.stringify({ connection: clean(connection) }) }),
  progress: () => request<Progress>("/api/progress"),
  practice: (id: string) => request<Practice>(`/api/labs/${id}/practice`, { method: "POST" }),
  diagnose: (id: string, body: { object: string; setting: string; value?: string }) =>
    request<DiagnosisResult>(`/api/labs/${id}/diagnose`, { method: "POST", body: JSON.stringify(body) }),
  review: (id: string) => request<Review>(`/api/labs/${id}/review`),
  exams: () => request<(Omit<Exam, "labs"> & { count: number })[]>("/api/exams"),
  exam: (id: string) => request<Exam>(`/api/exams/${id}`),
  startExam: (body: { module?: Module; difficulty?: Difficulty; count: number; minutes: number }) =>
    request<Exam>("/api/exams", { method: "POST", body: JSON.stringify(body) }),
  finishExam: (id: string) => request<Exam>(`/api/exams/${id}/finish`, { method: "POST" }),
  inspectConfig: (config: string) => request<OwnVirtual[]>("/api/labs/from-config/inspect", { method: "POST", body: JSON.stringify({ config }) }),
  labFromConfig: (body: { config: string; virtual: string; fault: string; ticket: string; tmos_version: string }) =>
    request<LabPayload>("/api/labs/from-config", { method: "POST", body: JSON.stringify(body) }),
  bundleUrl: (id: string) => `${API_BASE}/api/labs/${id}/bundle`,
};

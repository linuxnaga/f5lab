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
} from "./types";

export const API_BASE = (process.env.NEXT_PUBLIC_API_BASE ?? "http://localhost:8005").replace(/\/$/, "");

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

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
  });
  if (!res.ok) {
    let detail: unknown = res.statusText;
    try {
      detail = (await res.json()).detail;
    } catch {
      /* body was not JSON */
    }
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

export const api = {
  meta: () => request<Meta>("/api/meta"),
  health: () => request<{ status: string; llm: { openai: boolean; gemini: boolean } }>("/api/health"),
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
  preflight: (connection: HypervisorConnection) =>
    request<PreflightResult>("/api/hypervisors/preflight", {
      method: "POST",
      body: JSON.stringify({ connection: clean(connection) }),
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
  teardown: (id: string) => request<LabPayload>(`/api/labs/${id}/teardown`, { method: "POST" }),
  bundleUrl: (id: string) => `${API_BASE}/api/labs/${id}/bundle`,
};

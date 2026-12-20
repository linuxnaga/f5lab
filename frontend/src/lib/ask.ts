import { ApiError, api } from "./api";
import { DEMO } from "./site";

// What the AI tab asks for. The tab cleans the config and shows it; this only passes on what the person sent.
export async function askAboutConfig(p: Record<string, unknown>): Promise<Record<string, unknown>> {
  // The hosted demo has no backend, and must not go looking for one.
  if (DEMO) {
    if (p.status) return { enabled: false, provider: null, reachable: false };
    throw new Error("The hosted demo has no AI. Run your own copy to ask about a config.");
  }
  if (p.status) {
    try {
      const h = await api.health();
      return { enabled: Boolean(h.ask_config), provider: h.llm_default ?? null, reachable: true };
    } catch {
      return { enabled: false, provider: null, reachable: false };
    }
  }
  const text = (k: string) => (typeof p[k] === "string" ? (p[k] as string) : "");
  const history = Array.isArray(p.history) ? (p.history as { question: string; answer: string }[]).map((h) => ({ question: String(h.question), answer: String(h.answer) })) : [];
  try {
    return { ...(await api.askConfig({ question: text("question"), config: text("config"), findings: text("findings"), history })) };
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) throw new Error("Log in on the LabForge AI tab first, then ask again.");
    throw e;
  }
}

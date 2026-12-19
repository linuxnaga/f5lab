// The name a learner picked. It separates results on a shared server; it is not a login.
const KEY = "f5lab.learner";
const listeners = new Set<() => void>();

export const learnerName = (): string => {
  try { return localStorage.getItem(KEY) ?? ""; } catch { return ""; }
};
export function setLearnerName(name: string) {
  try { if (name) localStorage.setItem(KEY, name); else localStorage.removeItem(KEY); } catch { /* storage is off: names cannot be used */ }
  listeners.forEach((f) => f());
}
export function onLearnerChange(f: () => void): () => void {
  listeners.add(f);
  return () => { listeners.delete(f); };
}

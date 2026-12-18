// "Remember on this device": the config shared between tabs, kept in this browser's IndexedDB so a
// reload does not lose it. Off unless the person turns it on; turning it off or "Forget" deletes it.
// Nothing here talks to the network.

import type { Shared } from "./hub";

const DB = "f5-toolkit", STORE = "memory", KEY = "shared", FLAG = "f5tk.remember";

export const rememberOn = () => {
  try { return localStorage.getItem(FLAG) === "1"; } catch { return false; }
};

function open(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const r = indexedDB.open(DB, 1);
    r.onupgradeneeded = () => r.result.createObjectStore(STORE);
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}
async function tx<T>(mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const db = await open();
  try {
    return await new Promise<T>((resolve, reject) => {
      const req = fn(db.transaction(STORE, mode).objectStore(STORE));
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  } finally {
    db.close();
  }
}

export async function remember(s: Shared | null) {
  if (!rememberOn()) return;
  if (s) await tx("readwrite", (st) => st.put({ ...s, at: Date.now() }, KEY));
  else await tx("readwrite", (st) => st.delete(KEY));
}
export async function recall(): Promise<(Shared & { at: number }) | null> {
  if (!rememberOn()) return null;
  try { return ((await tx("readonly", (st) => st.get(KEY))) as (Shared & { at: number }) | undefined) ?? null; } catch { return null; }
}
export async function setRemember(on: boolean, current: Shared | null) {
  try { localStorage.setItem(FLAG, on ? "1" : "0"); } catch { /* storage blocked: stays off */ }
  if (on) await remember(current);
  else await forget();
}
export async function forget() {
  try { await tx("readwrite", (st) => st.delete(KEY)); } catch { /* nothing stored */ }
}

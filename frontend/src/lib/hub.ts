// The toolkit shell's message hub, kept free of React and the DOM so it can be tested
// (tools/shared/test.mjs runs the real tools/shared/bus.js against it).
//
// Tool frames say "hello" when they are ready, "share" a config they loaded, and ask to "open"
// another tool on an object. The hub keeps the latest shared config of each kind in memory,
// offers it to every other ready tool, and holds messages for tools that are not ready yet.

export type Shared = { kind: string; text: string; name: string; from: string };
export type InPair = { name: string; text: string };
export type BusMessage = {
  f5tk: 1;
  type: string;
  tool?: string;
  kind?: string;
  text?: string;
  name?: string;
  target?: string;
  from?: string;
  focus?: Record<string, unknown>;
  pair?: InPair[];
};
export type Outgoing = Omit<BusMessage, "f5tk">;
export type HubOptions = {
  send: (key: string, m: BusMessage) => void; // post to one tool frame
  open: (key: string) => void; // switch to a tool's tab
  onShared: (s: Shared | null) => void; // what the "Shared" chip shows
  canOpen: (key: string) => boolean; // a tool that has a frame
  later?: (fn: () => void) => void; // give a frame that just became visible a moment
  onPalette?: () => void; // Cmd/Ctrl-K pressed inside a tool
  onAsk?: (payload: Record<string, unknown>) => Promise<Record<string, unknown>>; // the AI tab asks the backend
};

export function createHub(o: HubOptions) {
  const ready = new Set<string>(), shared = new Map<string, Shared>(), pending = new Map<string, BusMessage[]>();
  const later = o.later ?? ((fn: () => void) => setTimeout(fn, 50));
  const send = (key: string, m: Outgoing) => o.send(key, { f5tk: 1, ...m });
  // Send now if the tool is listening, otherwise when it says hello.
  const queue = (key: string, m: Outgoing) => {
    if (ready.has(key)) later(() => send(key, m));
    else pending.set(key, [...(pending.get(key) ?? []), { f5tk: 1, ...m }]);
  };
  const share = (s: Shared, except: string) => {
    shared.set(s.kind, s);
    o.onShared(s);
    for (const k of ready) if (k !== except && k !== s.from) send(k, { type: "shared", ...s });
  };
  // Open content in a tool (the Start page, or a tool asking for it). A config also becomes the shared one.
  const deliver = (key: string, p: { text?: string; name?: string; share?: boolean; pair?: InPair[] }, from = "start") => {
    if (p.share && p.text) share({ kind: "config", text: p.text, name: p.name || "", from }, key);
    queue(key, { type: "load", text: p.text, name: p.name, pair: p.pair });
    o.open(key);
  };
  return {
    /** A message from the frame of tool `from`. The caller has already checked origin and source. */
    receive(from: string, d: BusMessage) {
      if (!d || d.f5tk !== 1) return;
      if (d.type === "hello") {
        ready.add(from);
        for (const s of shared.values()) if (s.from !== from) send(from, { type: "shared", ...s });
        for (const m of pending.get(from) ?? []) o.send(from, m);
        pending.delete(from);
      } else if (d.type === "share" && typeof d.text === "string" && d.kind) {
        share({ kind: d.kind, text: d.text, name: d.name || "", from }, from);
      } else if (d.type === "palette") {
        o.onPalette?.();
      } else if (d.type === "ask" && from === "ask" && o.onAsk && typeof d.name === "string") {
        const id = d.name; // only the AI tab may use this, and only when the person pressed Send there
        o.onAsk(d.focus ?? {}).then(
          (answer) => send(from, { type: "answer", name: id, focus: answer }),
          (e) => send(from, { type: "answer", name: id, focus: { error: e instanceof Error ? e.message : String(e) } }),
        );
      } else if (d.type === "deliver" && d.target && d.target !== from && o.canOpen(d.target) && (typeof d.text === "string" || Array.isArray(d.pair))) {
        // A tool asks to load content into another tab (the fleet view's "Open"): like the Start page.
        deliver(d.target, { text: d.text, name: d.name, share: typeof d.text === "string", pair: d.pair }, from);
      } else if (d.type === "open" && d.target && o.canOpen(d.target)) {
        queue(d.target, { type: "focus", from, focus: d.focus ?? {} });
        o.open(d.target);
      }
    },
    /** The Start page opens content in a tool. A config also becomes the shared one. */
    deliver,
    /** Ask frames to say hello again: one that loaded before the listener existed was not heard. */
    ping(keys: Iterable<string>) {
      for (const k of keys) send(k, { type: "ping" });
    },
    clear() {
      shared.clear();
      o.onShared(null);
    },
    /** A config remembered on this device, put back after a reload: offered to tools as they say hello. */
    restore(s: Shared) {
      if (!s || typeof s.text !== "string" || !s.kind) return;
      share(s, "");
    },
    state: { ready, shared, pending },
  };
}

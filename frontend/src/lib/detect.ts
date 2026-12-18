// Works out which toolkit tool reads a file, from its content first and its name second.
// Pure functions, so `node tools/start/test.mjs` can test them without a browser.

export type ToolKey = "ltm" | "gtm" | "apm" | "waf" | "irule" | "logs" | "nginx" | "state" | "as3view";
export type Detected = { tool: ToolKey | null; label: string; why: string };
export type InFile = { name: string; text: string };
export type Group = { tool: ToolKey; label: string; files: string[]; text: string; name: string; note: string; pair?: [InFile, InFile] };

const LOG_LINE =
  /^(?:<\d+>)?(?:\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}\S*)\s+\S+\s+(?:(?:emerg|alert|crit|err|error|warning|warn|notice|info|debug)\s+)?[^\s:[]+(?:\[\d+\])?:/i;
const TMSH = /^(ltm|gtm|apm|net|sys|security|asm|pem|auth|cm|wom|analytics)\s+\S/gm;
// Status blocks of tmsh show output (live state), with or without the "| " of nested blocks.
export const SHOW = /^[\s|]*(Ltm::(Virtual Server|Pool Member|Pool|Node)|CM::(Failover|Sync) Status)\b/m;

export const ARCHIVE = /\.(ucs|qkview|tgz|tar|tar\.gz)$/i; // opened by src/lib/archive.ts
export const OTHER_ARCHIVE = /\.(zip|7z|rar|bz2|xz)$/i;

export function detect(text: string, name = ""): Detected {
  const s = text.replace(/^\uFEFF/, "").trim();
  if (!s) return { tool: null, label: "Empty file", why: "There is nothing in it." };
  if (s.slice(0, 4000).includes("\0")) return { tool: null, label: "Not a text file", why: "The toolkit reads text exports and logs." };
  // JSON: a WAF policy, or something else
  if (s[0] === "{" || s[0] === "[") {
    try {
      const j0 = JSON.parse(s);
      const j = Array.isArray(j0) ? j0[0] || {} : j0;
      const p = j.policy || j;
      if (j.class === "AS3" || j.class === "ADC" || (j.declaration && j.declaration.class === "ADC"))
        return { tool: "as3view", label: "AS3 declaration", why: "It has \"class\": \"ADC\": the AS3 tab shows what it creates and checks it." };
      if (p && typeof p === "object" && (p.enforcementMode || p["blocking-settings"] || p["signature-sets"] || p.template || p.urls || p.parameters))
        return { tool: "waf", label: "WAF policy (JSON)", why: "It has WAF policy settings such as enforcement mode or blocking settings." };
      return { tool: null, label: "JSON file", why: "It is JSON, but not a WAF policy." };
    } catch {
      return { tool: null, label: "Broken JSON", why: "It starts like JSON but does not parse." };
    }
  }
  if (s[0] === "<") {
    if (/<policy\b/i.test(s) && /<(blocking|enforcement_mode|attack_signatures|urls|parameters|violation)\b/i.test(s))
      return { tool: "waf", label: "WAF policy (XML)", why: "It is an ASM / Advanced WAF policy export." };
    return { tool: null, label: "XML or HTML file", why: "It is not a WAF policy export." };
  }
  if (SHOW.test(s)) return { tool: "state", label: "tmsh show output", why: "Status blocks from tmsh show: what was up or down when it was taken." };
  // tmsh config: count top-level objects by module
  const count: Record<string, number> = {};
  for (const m of s.matchAll(TMSH)) count[m[1]] = (count[m[1]] || 0) + 1;
  const ltm = (count.ltm || 0) + (count.net || 0), gtm = count.gtm || 0, apm = count.apm || 0;
  const header = /^#TMSH-VERSION/m.test(s);
  if (gtm && gtm >= ltm && gtm >= apm) return { tool: "gtm", label: "BIG-IP DNS config", why: `${gtm} gtm objects${/bigip_gtm/i.test(name) ? ", and the name says bigip_gtm.conf" : ""}.` };
  if (apm && apm >= 3 && /apm policy access-policy/.test(s) && apm >= ltm) return { tool: "apm", label: "BIG-IP APM config", why: `${apm} apm objects, with an access policy.` };
  if (ltm) {
    const extra = apm && /apm policy access-policy/.test(s) ? " It also has APM policies, which the APM visualizer can show." : "";
    return { tool: "ltm", label: /bigip_base/i.test(name) || (!count.ltm && count.net) ? "BIG-IP base config" : "BIG-IP LTM config", why: `${count.ltm || 0} ltm and ${count.net || 0} net objects.${extra}` };
  }
  if (apm) return { tool: "apm", label: "BIG-IP APM config", why: `${apm} apm objects.` };
  // An iRule on its own: "when EVENT {" blocks and no tmsh objects
  if (/^\s*when\s+[A-Z][A-Z0-9_]*\b[^{\n]*\{/m.test(s)) return { tool: "irule", label: "iRule", why: "It has \"when EVENT {\" blocks." };
  // Logs: most of the first lines look like BIG-IP syslog
  const lines = s.split(/\r?\n/).slice(0, 200).filter((l) => l.trim());
  const logHits = lines.filter((l) => LOG_LINE.test(l)).length;
  if (logHits >= 3 || (lines.length && logHits / lines.length >= 0.5))
    return { tool: "logs", label: "BIG-IP log", why: `${logHits} of the first ${lines.length} lines are syslog lines.` };
  // nginx
  if (/^\s*(http|server|events|upstream|stream)\s*\{/m.test(s) || (/;\s*$/m.test(s) && /^\s*(listen|server_name|proxy_pass|location|root|worker_processes)\b/m.test(s)))
    return { tool: "nginx", label: "nginx config", why: "It has nginx blocks or directives." };
  if (header) return { tool: null, label: "BIG-IP config", why: "It is a tmsh export, but has no LTM, DNS or APM objects these tools read." };
  return { tool: null, label: "Unknown file", why: "It is not a BIG-IP config, log, WAF policy or nginx config that the toolkit knows." };
}

const LABEL: Record<ToolKey, string> = { as3view: "AS3 declaration", state: "Health report", ltm: "LTM viewer", gtm: "GTM viewer", apm: "APM visualizer", waf: "WAF policy", irule: "iRule analyzer", logs: "Log timeline", nginx: "NginxLens" };
export const toolLabel = (t: ToolKey) => LABEL[t];

// Rotated logs read oldest first: ltm.3.gz, ltm.2.gz, ltm.1, ltm.
const rotation = (n: string) => {
  const m = /\.(\d+)(?:\.gz)?(?: \(from [^)]*\))?$/.exec(n);
  return m ? -Number(m[1]) : 0;
};

// Files of one kind go to one tool together: bigip.conf with bigip_base.conf, a log with its
// rotated parts. Two full configs of the same kind can also be compared in Config diff.
export function groupFiles(files: InFile[]): { groups: Group[]; skipped: { name: string; label: string; why: string }[] } {
  const by = new Map<ToolKey, { f: InFile; d: Detected }[]>(), skipped: { name: string; label: string; why: string }[] = [];
  for (const f of files) {
    const d = detect(f.text, f.name);
    if (!d.tool) skipped.push({ name: f.name, label: d.label, why: d.why });
    else by.set(d.tool, [...(by.get(d.tool) || []), { f, d }]);
  }
  const groups: Group[] = [];
  for (const [tool, l] of by) {
    if (tool === "logs") l.sort((a, b) => rotation(a.f.name) - rotation(b.f.name) || a.f.name.localeCompare(b.f.name));
    else l.sort((a, b) => Number(/base/i.test(b.f.name)) - Number(/base/i.test(a.f.name)) || a.f.name.localeCompare(b.f.name));
    const one = tool === "waf" || tool === "nginx" || tool === "irule";
    const use = one ? l.slice(0, 1) : l;
    const full = l.filter((x) => x.d.label !== "BIG-IP base config");
    const g: Group = {
      tool, label: use.length === 1 ? use[0].d.label : `${use.length} files`, files: use.map((x) => x.f.name),
      text: use.map((x) => x.f.text.replace(/^\uFEFF/, "")).join("\n"), name: use.map((x) => x.f.name).join(", "),
      note: one && l.length > 1 ? `Only ${l[0].f.name} is opened; this tab shows one file at a time.` : use.length > 1 ? (tool === "logs" ? "Read together, oldest first." : "Read together as one config.") : use[0].d.why,
    };
    if ((tool === "ltm" || tool === "gtm" || tool === "apm") && full.length === 2) {
      // Names like "old" or "backup" go on the Before side, "new" or "after" on the After side.
      const age = (n: string) => (/(before|old|orig|prev|backup|bak|pre)/i.test(n) ? -1 : /(after|new|post|current)/i.test(n) ? 1 : 0);
      const [x, y] = [full[0].f, full[1].f].sort((a, b) => age(a.name) - age(b.name) || a.name.localeCompare(b.name, undefined, { numeric: true }));
      g.pair = [x, y];
      g.note = "Two full configs: compare them in Config diff, or open them together as one.";
    }
    groups.push(g);
  }
  return { groups, skipped };
}

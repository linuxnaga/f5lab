// Reads BIG-IP UCS and qkview archives (gzipped tar files) in the browser and picks out what the
// toolkit's tools read. Certificates in the archive's file store are decoded here (X.509 DER) so
// the SSL report gets real expiry dates, which a saved bigip.conf does not hold.
// Pure functions apart from gunzip, so `node tools/start/archive.test.mjs` can test them.

export type TarEntry = { path: string; data: Uint8Array };
// Status blocks of tmsh show output (the same test as SHOW in detect.ts).
const SHOW = /^[\s|]*(Ltm::(Virtual Server|Pool Member|Pool|Node)|CM::(Failover|Sync) Status)\b/m;
// sans keep their type, as tmsh and OpenSSL print them: "DNS:www.example.com", "IP Address:192.0.2.1".
export type CertInfo = { name: string; subject: string; issuer: string; notAfter: number; keyType: "RSA" | "ECDSA" | "DSA" | ""; keySize: number; curve: string; sans: string[] };
export type Unpacked = {
  kind: "UCS" | "qkview" | "tar";
  files: { name: string; text: string }[]; // ready for the Start page's grouping
  certs: CertInfo[];
  notes: string[];
};

const td = new TextDecoder();
export const isGzip = (b: Uint8Array) => b.length > 2 && b[0] === 0x1f && b[1] === 0x8b;

export async function gunzip(b: Uint8Array): Promise<Uint8Array> {
  const stream = new Blob([b as BlobPart]).stream().pipeThrough(new DecompressionStream("gzip"));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

/* ---------- tar: ustar, GNU long names and pax headers ---------- */
export function readTar(b: Uint8Array): TarEntry[] {
  const out: TarEntry[] = [];
  const str = (o: number, n: number) => {
    let e = o;
    while (e < o + n && b[e] !== 0) e++;
    return td.decode(b.subarray(o, e));
  };
  const num = (o: number, n: number) => {
    if (b[o] & 0x80) { let v = 0; for (let i = o + 1; i < o + n; i++) v = v * 256 + b[i]; return v; } // GNU base-256 for big files
    return parseInt(str(o, n).trim() || "0", 8);
  };
  let p = 0, longName = "", paxPath = "";
  while (p + 512 <= b.length) {
    let zero = true;
    for (let i = p; i < p + 512; i++) if (b[i]) { zero = false; break; }
    if (zero) break;
    const size = num(p + 124, 12), type = String.fromCharCode(b[p + 156] || 48);
    let name = str(p, 100);
    if (str(p + 257, 5) === "ustar") { const prefix = str(p + 345, 155); if (prefix) name = prefix + "/" + name; }
    const start = p + 512, end = start + size;
    if (end > b.length) throw new Error("The archive is cut short.");
    if (type === "L") longName = str(start, size);
    else if (type === "x") {
      // pax records: "<len> key=value\n"
      const t = td.decode(b.subarray(start, end));
      for (let i = 0; i < t.length;) {
        const sp = t.indexOf(" ", i), len = parseInt(t.slice(i, sp), 10);
        if (!(len > 0)) break;
        const rec = t.slice(sp + 1, i + len - 1), eq = rec.indexOf("=");
        if (rec.slice(0, eq) === "path") paxPath = rec.slice(eq + 1);
        i += len;
      }
    } else if (type === "g") {
      // global pax header: nothing we need
    } else {
      if (type === "0" || type === "7" || type === "\0") out.push({ path: (paxPath || longName || name).replace(/^\.\//, ""), data: b.subarray(start, end) });
      longName = "";
      paxPath = "";
    }
    p = start + Math.ceil(size / 512) * 512;
  }
  return out;
}

/* ---------- X.509: just what the SSL report needs ---------- */
type Node = { tag: number; start: number; end: number; hdr: number };
function node(b: Uint8Array, p: number): Node {
  const tag = b[p];
  let len = b[p + 1], hdr = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + b[p + 2 + i];
    hdr = 2 + n;
  }
  if (p + hdr + len > b.length) throw new Error("bad DER length");
  return { tag, start: p + hdr, end: p + hdr + len, hdr: p };
}
function kids(b: Uint8Array, n: Node): Node[] {
  const out: Node[] = [];
  for (let p = n.start; p < n.end;) { const k = node(b, p); out.push(k); p = k.end; }
  return out;
}
function oid(b: Uint8Array, n: Node) {
  const v = b.subarray(n.start, n.end), out = [Math.floor(v[0] / 40), v[0] % 40];
  for (let i = 1, x = 0; i < v.length; i++) { x = x * 128 + (v[i] & 0x7f); if (!(v[i] & 0x80)) { out.push(x); x = 0; } }
  return out.join(".");
}
const ATTR: Record<string, string> = { "2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O", "2.5.4.11": "OU", "1.2.840.113549.1.9.1": "emailAddress" };
function dn(b: Uint8Array, n: Node) {
  const parts: string[] = [];
  for (const set of kids(b, n)) for (const atv of kids(b, set)) {
    const [o, v] = kids(b, atv);
    parts.push(`${ATTR[oid(b, o)] || oid(b, o)}=${td.decode(b.subarray(v.start, v.end))}`);
  }
  return parts.join(",");
}
function time(b: Uint8Array, n: Node) {
  const s = td.decode(b.subarray(n.start, n.end));
  const m = n.tag === 0x17 ? /^(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?Z$/.exec(s) : /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?/.exec(s);
  if (!m) return NaN;
  const y = n.tag === 0x17 ? (+m[1] < 50 ? 2000 + +m[1] : 1900 + +m[1]) : +m[1];
  return Date.UTC(y, +m[2] - 1, +m[3], +m[4], +m[5], +(m[6] || 0));
}
const CURVES: Record<string, [string, number]> = { "1.2.840.10045.3.1.7": ["prime256v1", 256], "1.3.132.0.34": ["secp384r1", 384], "1.3.132.0.35": ["secp521r1", 521] };

export function parseCert(der: Uint8Array): Omit<CertInfo, "name"> {
  const cert = node(der, 0), [tbs] = kids(der, cert);
  let f = kids(der, tbs);
  if (f[0].tag === 0xa0) f = f.slice(1); // explicit version
  const [, , issuer, validity, subject, spki, ...rest] = f;
  const [, notAfter] = kids(der, validity);
  let keyType: CertInfo["keyType"] = "", keySize = NaN, curve = "";
  const [alg, key] = kids(der, spki), [algOid, params] = kids(der, alg), ao = oid(der, algOid);
  if (ao === "1.2.840.113549.1.1.1") {
    keyType = "RSA";
    const [mod] = kids(der, node(der, key.start + 1)); // BIT STRING: skip the unused-bits byte
    let s = mod.start;
    while (der[s] === 0 && s < mod.end) s++;
    keySize = (mod.end - s - 1) * 8 + (32 - Math.clz32(der[s]));
  } else if (ao === "1.2.840.10045.2.1") {
    keyType = "ECDSA";
    const c = params && params.tag === 0x06 ? CURVES[oid(der, params)] : undefined;
    if (c) [curve, keySize] = c;
  } else if (ao === "1.2.840.10040.4.1") keyType = "DSA";
  const sans: string[] = [];
  const ext = rest.find((x) => x.tag === 0xa3);
  if (ext) for (const e of kids(der, kids(der, ext)[0])) {
    const ek = kids(der, e);
    if (oid(der, ek[0]) !== "2.5.29.17") continue;
    const oct = ek[ek.length - 1];
    for (const g of kids(der, node(der, oct.start))) {
      if (g.tag === 0x82) sans.push("DNS:" + td.decode(der.subarray(g.start, g.end)));
      else if (g.tag === 0x87) {
        const v = der.subarray(g.start, g.end);
        sans.push("IP Address:" + (v.length === 4 ? [...v].join(".") : Array.from({ length: v.length / 2 }, (_, i) => ((v[2 * i] << 8) | v[2 * i + 1]).toString(16).toUpperCase()).join(":")));
      }
    }
  }
  return { subject: dn(der, subject), issuer: dn(der, issuer), notAfter: time(der, notAfter), keyType, keySize, curve, sans };
}
export function pemCerts(text: string): Uint8Array[] {
  const out: Uint8Array[] = [];
  for (const m of text.matchAll(/-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g)) {
    const bin = atob(m[1].replace(/\s+/g, ""));
    out.push(Uint8Array.from(bin, (c) => c.charCodeAt(0)));
  }
  return out;
}
// The tmsh lines the SSL report reads, so a certificate from the file store looks like `tmsh list sys file ssl-cert`.
export function certTmsh(c: CertInfo) {
  const q = (s: string) => `"${s.replace(/["\\]/g, "\\$&")}"`;
  return `sys file ssl-cert ${c.name} {\n${c.keySize ? `    certificate-key-size ${c.keySize}\n` : ""}${c.curve ? `    certificate-key-curve-name ${c.curve}\n` : ""}${Number.isFinite(c.notAfter) ? `    expiration-date ${Math.floor(c.notAfter / 1000)}\n` : ""}    issuer ${q(c.issuer)}\n    key-type ${c.keyType === "ECDSA" ? "ec-private" : c.keyType === "DSA" ? "dsa-private" : "rsa-private"}\n    subject ${q(c.subject)}\n${c.sans.length ? `    subject-alternative-name ${q(c.sans.join(", "))}\n` : ""}}\n`;
}

/* ---------- Picking the files the toolkit reads ---------- */
const LOG = /(?:^|\/)var\/log\/(ltm|gtm)(\.\d+)?(\.gz)?$/;
export async function unpack(bytes: Uint8Array, archiveName: string): Promise<Unpacked> {
  if (!isGzip(bytes) && !/\.tar$/i.test(archiveName)) {
    throw new Error(/\.ucs$/i.test(archiveName) ? "This UCS is not a gzip archive. It may be encrypted with a passphrase; save it again without one to open it here." : "This is not a gzip or tar archive.");
  }
  const tar = readTar(isGzip(bytes) ? await gunzip(bytes) : bytes);
  const kind: Unpacked["kind"] = tar.some((e) => /(^|\/)var\/tmp\/qkview|qkview_info|(^|\/)config\/mcp_module\.xml$/.test(e.path)) || /qkview/i.test(archiveName) ? "qkview" : tar.some((e) => /(^|\/)ucs_version$|(^|\/)config\/bigip\.conf$/.test(e.path)) ? "UCS" : "tar";
  const from = ` (from ${archiveName})`, files: Unpacked["files"] = [], certs: CertInfo[] = [], notes: string[] = [];
  const text = (e: TarEntry) => td.decode(e.data);
  const pick = (re: RegExp) => tar.filter((e) => re.test(e.path)).sort((a, b) => a.path.localeCompare(b.path));
  // Configs: /Common first, then each partition. Base config separately so the Start page reads them together.
  const main = pick(/(?:^|\/)config\/bigip\.conf$/), base = pick(/(?:^|\/)config\/bigip_base\.conf$/), gtm = pick(/(?:^|\/)config\/bigip_gtm\.conf$/);
  const parts = pick(/(?:^|\/)config\/partitions\/[^/]+\/bigip(_base)?\.conf$/);
  // Certificates from the file store: config/filestore/files_d/<Partition>_d/certificate_d/:<Partition>:<name>_<id>_<rev>
  for (const e of pick(/(?:^|\/)filestore\/files_d\/[^/]+_d\/certificate_d\/[^/]+$/)) {
    const fn = e.path.split("/").pop() || "", m = /^:([^:]+):(.+?)_\d+_\d+$/.exec(fn);
    if (!m) continue;
    const pems = pemCerts(text(e));
    if (!pems.length) continue;
    try {
      // A bundle holds many certificates; the first is enough to name the file and its expiry.
      certs.push({ name: `/${m[1]}/${m[2]}`, ...parseCert(pems[0]) });
    } catch {
      notes.push(`Could not read certificate ${m[2]}.`);
    }
  }
  const mainText = [...main, ...parts.filter((p) => !/_base\.conf$/.test(p.path))].map(text).join("\n");
  const certText = certs.map(certTmsh).join("");
  // From the license, only the service check date (the upgrade check compares it with the target version's).
  const lic = pick(/(?:^|\/)config\/bigip\.license$/).map(text).join("\n"), svc = /Service check date\s*:\s*(\d{8})/i.exec(lic);
  const licText = svc ? `\n# Service check date : ${svc[1]} (from bigip.license)\n` : "";
  if (mainText || certText) files.push({ name: "bigip.conf" + from, text: mainText + (certText ? "\n" + certText : "") + licText });
  // Accounts live in a file of their own. The hardening check reads their roles and shells; the password hashes stay behind.
  const users = pick(/(?:^|\/)config\/bigip_user\.conf$/).map(text).join("\n").replace(/^\s*(encrypted-)?password\s.*\n?/gm, "");
  const baseText = [...[...base, ...parts.filter((p) => /_base\.conf$/.test(p.path))].map(text), ...(base.length && users.trim() ? [users] : [])].join("\n");
  if (baseText) files.push({ name: "bigip_base.conf" + from, text: baseText });
  if (gtm.length) files.push({ name: "bigip_gtm.conf" + from, text: gtm.map(text).join("\n") });
  // Logs, the rotated ones unpacked again; names keep their rotation number so they are read oldest first.
  for (const e of pick(LOG)) {
    const m = LOG.exec(e.path)!;
    try {
      const data = m[3] ? await gunzip(e.data) : e.data;
      files.push({ name: `${m[1]}${m[2] || ""}${from}`, text: td.decode(data) });
    } catch {
      notes.push(`Could not unpack ${e.path}.`);
    }
  }
  // tmsh show output a qkview carries (status of virtual servers, pools, failover), wherever it is.
  if (kind === "qkview") {
    const shows: string[] = [];
    let size = 0;
    for (const e of tar) {
      if (e.data.length > 32 * 2 ** 20 || /(^|\/)(config|var\/log)\//.test(e.path) || e.data.subarray(0, 4000).includes(0) || size > 64 * 2 ** 20) continue;
      const t = text(e);
      if (SHOW.test(t)) { shows.push(t); size += t.length; }
    }
    if (shows.length) { files.push({ name: "tmsh show output" + from, text: shows.join("\n") }); notes.push(`Live state: tmsh show output from ${shows.length} file${shows.length === 1 ? "" : "s"} in the qkview.`); }
  }
  if (parts.length) notes.push(`${parts.length} partition config file${parts.length === 1 ? "" : "s"} included.`);
  if (certs.length) notes.push(`${certs.length} certificate${certs.length === 1 ? "" : "s"} read from the file store, with expiry dates.`);
  if (!files.length) notes.push(`No bigip.conf, bigip_gtm.conf or ltm logs in this ${kind === "tar" ? "archive" : kind}.`);
  return { kind, files, certs, notes };
}

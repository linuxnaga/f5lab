/* ---------- 1. Reading a WAF policy ----------
 * Reads F5 Advanced WAF / ASM policies exported as JSON (the declarative format, also used by
 * NGINX App Protect, and BIG-IP's full JSON export) and, best effort, classic XML exports.
 * Everything is turned into one plain model so the checks do not care which format came in.
 */
const plural = (n, w, ws) => `${n} ${n === 1 ? w : ws || w + 's'}`;
const VIOL = {
  VIOL_ATTACK_SIGNATURE: 'Attack signature detected', VIOL_EVASION: 'Evasion technique detected', VIOL_HTTP_PROTOCOL: 'HTTP protocol compliance failed', VIOL_THREAT_CAMPAIGN: 'Threat campaign detected',
  VIOL_RATING_THREAT: 'Request is likely a threat (violation rating 4-5)', VIOL_RATING_NEED_EXAMINATION: 'Request needs examination (violation rating 3)', VIOL_BLACKLISTED_IP: 'IP address is in the deny list',
  VIOL_FILETYPE: 'Illegal file type', VIOL_METHOD: 'Illegal method', VIOL_URL: 'Illegal URL', VIOL_URL_LENGTH: 'Illegal URL length', VIOL_URL_METACHAR: 'Illegal meta character in URL', VIOL_URL_CONTENT_TYPE: 'Illegal request content type',
  VIOL_PARAMETER: 'Illegal parameter', VIOL_PARAMETER_VALUE_METACHAR: 'Illegal meta character in value', VIOL_PARAMETER_NAME_METACHAR: 'Illegal meta character in parameter name', VIOL_PARAMETER_VALUE_LENGTH: 'Illegal parameter value length',
  VIOL_PARAMETER_DATA_TYPE: 'Illegal parameter data type', VIOL_PARAMETER_STATIC_VALUE: 'Illegal static parameter value', VIOL_PARAMETER_EMPTY_VALUE: 'Illegal empty parameter value', VIOL_PARAMETER_REPEATED: 'Illegal repeated parameter name',
  VIOL_PARAMETER_MULTIPART_NULL_VALUE: 'Null in multi-part parameter value', VIOL_PARAMETER_VALUE_BASE64: 'Illegal Base64 value', VIOL_PARAMETER_NUMERIC_VALUE: 'Illegal parameter numeric value',
  VIOL_COOKIE_MODIFIED: 'Modified domain cookie(s)', VIOL_COOKIE_MALFORMED: 'Cookie not RFC-compliant', VIOL_COOKIE_LENGTH: 'Illegal cookie length', VIOL_ASM_COOKIE_MODIFIED: 'Modified ASM cookie', VIOL_COOKIE_EXPIRED: 'Expired timestamp',
  VIOL_HEADER_LENGTH: 'Illegal header length', VIOL_HEADER_METACHAR: 'Illegal meta character in header', VIOL_HEADER_REPEATED: 'Illegal repeated header', VIOL_MANDATORY_HEADER: 'Mandatory HTTP header is missing',
  VIOL_REQUEST_MAX_LENGTH: 'Request length exceeds defined buffer size', VIOL_REQUEST_LENGTH: 'Illegal request length', VIOL_POST_DATA_LENGTH: 'Illegal POST data length', VIOL_QUERY_STRING_LENGTH: 'Illegal query string length',
  VIOL_JSON_MALFORMED: 'Malformed JSON data', VIOL_JSON_FORMAT: 'JSON data does not comply with format settings', VIOL_XML_MALFORMED: 'Malformed XML data', VIOL_XML_FORMAT: 'XML data does not comply with format settings',
  VIOL_DATA_GUARD: 'Data Guard: information leakage detected', VIOL_BRUTE_FORCE: 'Brute force attack detected', VIOL_CSRF: 'CSRF attack detected', VIOL_MANDATORY_PARAMETER: 'Mandatory parameter is missing',
  VIOL_HTTP_RESPONSE_STATUS: 'Illegal HTTP status in response', VIOL_ENCODING: 'Failed to convert character', VIOL_LOGIN_URL_BYPASSED: 'Login URL bypassed', VIOL_LOGIN_URL_EXPIRED: 'Login URL expired',
  VIOL_GEOLOCATION: 'Access from disallowed geolocation', VIOL_MALICIOUS_IP: 'Access from malicious IP address', VIOL_FILE_UPLOAD: 'Disallowed file upload content detected', VIOL_FILE_UPLOAD_IN_BODY: 'Disallowed file upload content in body',
  VIOL_REDIRECT: 'Illegal redirection attempt', VIOL_DYNAMIC_SESSION: 'Illegal session ID in URL', VIOL_FLOW: 'Illegal flow to URL', VIOL_GRAPHQL_MALFORMED: 'Malformed GraphQL data',
};
// Violations a policy in blocking mode should block, or it gives little protection.
const KEY_VIOL = ['VIOL_ATTACK_SIGNATURE', 'VIOL_EVASION', 'VIOL_HTTP_PROTOCOL', 'VIOL_THREAT_CAMPAIGN', 'VIOL_RATING_THREAT', 'VIOL_BLACKLISTED_IP', 'VIOL_REQUEST_MAX_LENGTH', 'VIOL_ASM_COOKIE_MODIFIED', 'VIOL_FILETYPE', 'VIOL_METHOD', 'VIOL_MALICIOUS_IP'];
const SENSITIVE = /pass(word|wd|phrase)?|pwd|secret|token|otp|pin\b|ssn|card|cvv|cvc/i;

/* Small XML reader: elements, attributes, text, CDATA. Enough for policy exports. */
function parseXml(s) {
  const root = { tag: '#root', attrs: {}, kids: [], text: '' }, stack = [root];
  const ent = t => t.replace(/&(lt|gt|amp|quot|apos|#\d+|#x[0-9a-f]+);/gi, (m, e) => ({ lt: '<', gt: '>', amp: '&', quot: '"', apos: "'" }[e.toLowerCase()] || (e[1] === 'x' || e[1] === 'X' ? String.fromCodePoint(parseInt(e.slice(2), 16)) : String.fromCodePoint(+e.slice(1)))));
  const re = /<!\[CDATA\[([\s\S]*?)\]\]>|<!--[\s\S]*?-->|<\?[\s\S]*?\?>|<!DOCTYPE[^>]*>|<\/\s*([\w:.-]+)\s*>|<([\w:.-]+)((?:\s+[\w:.-]+\s*=\s*(?:"[^"]*"|'[^']*'))*)\s*(\/?)>|([^<]+)/gi;
  let m;
  while ((m = re.exec(s))) {
    const top = stack[stack.length - 1];
    if (m[1] !== undefined) top.text += m[1];
    else if (m[2]) { if (stack.length > 1) stack.pop(); }
    else if (m[3]) {
      const el = { tag: m[3], attrs: {}, kids: [], text: '' };
      for (const a of (m[4] || '').matchAll(/([\w:.-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g)) el.attrs[a[1]] = ent(a[2] !== undefined ? a[2] : a[3]);
      top.kids.push(el); if (!m[5]) stack.push(el);
    } else if (m[6] !== undefined && m[6].trim()) top.text += ent(m[6]);
  }
  if (stack.length > 1) throw new Error(`The XML ends before <${stack[stack.length - 1].tag}> is closed.`);
  return root;
}
const xAll = (el, tag, out = []) => { for (const k of el.kids) { if (k.tag === tag) out.push(k); xAll(k, tag, out); } return out; };
const xVal = (el, ...names) => { for (const n of names) { if (el.attrs[n] !== undefined) return el.attrs[n]; const k = el.kids.find(c => c.tag === n); if (k) return k.text.trim(); } return undefined; };
const xBool = v => v === undefined ? undefined : /^(true|yes|enabled|1|on)$/i.test(String(v).trim());

const jb = v => v === undefined || v === null ? undefined : typeof v === 'boolean' ? v : /^(true|yes|enabled|1)$/i.test(String(v));
const arr = v => Array.isArray(v) ? v : v ? [v] : [];
function fromJson(j) {
  const p = j.policy || j, bs = p['blocking-settings'] || p.blockingSettings || {}, ss = p['signature-settings'] || p.signatureSettings || {};
  const ent = (l, f) => arr(l).map(f);
  return {
    src: 'json', raw: j, name: p.name || p.fullPath || '(unnamed)', template: (p.template && (p.template.name || p.template)) || '', mode: p.enforcementMode || '', lang: p.applicationLanguage || '',
    description: p.description || '', learning: (p['policy-builder'] || p.policyBuilder || {}).learningMode || '', sigStaging: jb(ss.signatureStaging),
    violations: ent(bs.violations, v => ({ name: v.name || '', desc: v.description || VIOL[v.name] || '', alarm: jb(v.alarm), block: jb(v.block), learn: jb(v.learn) })),
    evasions: ent(bs.evasions, v => ({ name: v.description || v.name || '', enabled: jb(v.enabled) })),
    protocols: ent(bs['http-protocols'] || bs.httpProtocols, v => ({ name: v.description || v.name || '', enabled: jb(v.enabled) })),
    sets: ent(p['signature-sets'] || p.signatureSets, s => ({ name: s.name || (s.signatureSet && s.signatureSet.name) || '', alarm: jb(s.alarm), block: jb(s.block), learn: jb(s.learn) })),
    sigs: ent(p.signatures, s => ({ id: String(s.signatureId || s.id || ''), name: s.name || '', enabled: jb(s.enabled), staged: jb(s.performStaging) })),
    urls: ent(p.urls, u => ({ name: u.name, type: u.type || (/[*?]/.test(u.name) ? 'wildcard' : 'explicit'), protocol: u.protocol || '', method: u.method || '', allowed: jb(u.isAllowed), staging: jb(u.performStaging), sigCheck: jb(u.attackSignaturesCheck), overrides: arr(u.signatureOverrides).length })),
    params: ent(p.parameters, q => ({ name: q.name, type: q.type || (/[*?]/.test(q.name) ? 'wildcard' : 'explicit'), level: q.level || '', staging: jb(q.performStaging), sigCheck: jb(q.attackSignaturesCheck), sensitive: jb(q.sensitiveParameter), valueType: q.valueType || '', dataType: q.dataType || '', overrides: arr(q.signatureOverrides).length })),
    filetypes: ent(p.filetypes || p.fileTypes, f => ({ name: f.name, type: f.type || (/[*?]/.test(f.name) ? 'wildcard' : 'explicit'), allowed: jb(f.allowed), staging: jb(f.performStaging) })),
    headers: ent(p.headers, h => ({ name: h.name, type: h.type || 'explicit', sigCheck: jb(h.checkSignatures), mandatory: jb(h.mandatory) })),
    cookies: ent(p.cookies, c => ({ name: c.name, type: c.type || 'explicit', staging: jb(c.performStaging), enforcement: c.enforcementType || '', sigCheck: jb(c.attackSignaturesCheck) })),
    methods: arr(p.methods).map(m => typeof m === 'string' ? m : m.name).filter(Boolean),
    ips: ent(p['whitelist-ips'] || p['allowlist-ips'] || p.whitelistIps || p.ipAddressExceptions, x => ({ ip: x.ipAddress || '', mask: x.ipMask || '', block: x.blockRequests || '', neverLog: jb(x.neverLogRequests), ignoreAnomalies: jb(x.ignoreAnomalies), ignoreIpReputation: jb(x.ignoreIpReputation) })),
    trustXff: jb((p.general || {}).trustXff), xffHeaders: arr((p.general || {}).customXffHeaders),
    dataGuard: p['data-guard'] || p.dataGuard ? jb((p['data-guard'] || p.dataGuard).enabled) : undefined,
    bruteForce: arr(p['brute-force-attack-preventions'] || p.bruteForceAttackPreventions).length, loginPages: arr(p['login-pages'] || p.loginPages).length,
    serverTech: arr(p['server-technologies'] || p.serverTechnologies).map(t => t.serverTechnologyName || t.name).filter(Boolean),
    responsePages: arr(p['response-pages'] || p.responsePages).length, botDefense: p['bot-defense'] ? jb(p['bot-defense'].settings ? p['bot-defense'].settings.isEnabled : p['bot-defense'].isEnabled) : undefined,
    threatCampaigns: arr(p['threat-campaigns'] || p.threatCampaigns).length,
  };
}
function fromXml(x) {
  const pol = xAll(x, 'policy')[0] || x, first = (t) => xAll(pol, t)[0];
  const txt = (...tags) => { for (const t of tags) { const e = first(t); if (e && e.text.trim()) return e.text.trim(); } return ''; };
  const rows = (tags, f) => tags.flatMap(t => xAll(pol, t)).map(f);
  const nm = e => xVal(e, 'name', 'id') || e.text.trim();
  return {
    src: 'xml', raw: null, name: pol.attrs.name || txt('name') || '(unnamed)', template: txt('template', 'policy_template'), mode: txt('enforcement_mode', 'enforcementMode'), lang: txt('encoding', 'application_language'),
    description: txt('description'), learning: txt('learning_mode', 'policy_builder_learning_mode'), sigStaging: xBool(txt('signature_staging', 'staging_enabled', 'enable_staging') || undefined),
    violations: rows(['violation'], e => { const c = [e.attrs.id, e.attrs.name, xVal(e, 'name')], n = c.find(x => /^VIOL_/.test(x || '')) || c.find(Boolean) || ''; return { name: n, desc: VIOL[n] || xVal(e, 'description') || '', alarm: xBool(xVal(e, 'alarm')), block: xBool(xVal(e, 'block')), learn: xBool(xVal(e, 'learn')) }; }),
    evasions: rows(['evasion', 'evasion_setting'], e => ({ name: xVal(e, 'description', 'name') || '', enabled: xBool(xVal(e, 'enabled')) })),
    protocols: rows(['http_protocol', 'http_protocol_compliance_check'], e => ({ name: xVal(e, 'description', 'name') || '', enabled: xBool(xVal(e, 'enabled')) })),
    sets: rows(['signature_set'], e => ({ name: xVal(e, 'name') || (e.kids.find(k => k.tag === 'set') || { attrs: {} }).attrs.name || '', alarm: xBool(xVal(e, 'alarm')), block: xBool(xVal(e, 'block')), learn: xBool(xVal(e, 'learn')) })).filter(s => s.name),
    sigs: rows(['signature'], e => ({ id: String(xVal(e, 'signature_id', 'id') || ''), name: xVal(e, 'name') || '', enabled: xBool(xVal(e, 'enabled')), staged: xBool(xVal(e, 'in_staging', 'perform_staging', 'staging')) })).filter(s => s.id),
    urls: rows(['url'], e => ({ name: nm(e), type: xVal(e, 'type') || 'explicit', protocol: xVal(e, 'protocol') || '', method: xVal(e, 'method') || '', allowed: xBool(xVal(e, 'is_allowed', 'allowed')), staging: xBool(xVal(e, 'perform_staging', 'in_staging')), sigCheck: xBool(xVal(e, 'check_signatures', 'attack_signatures_check')), overrides: 0 })),
    params: rows(['parameter'], e => ({ name: nm(e), type: xVal(e, 'type') || 'explicit', level: xVal(e, 'level') || '', staging: xBool(xVal(e, 'perform_staging', 'in_staging')), sigCheck: xBool(xVal(e, 'check_signatures', 'attack_signatures_check')), sensitive: xBool(xVal(e, 'is_sensitive', 'sensitive_parameter')), valueType: xVal(e, 'value_type') || '', dataType: xVal(e, 'data_type') || '', overrides: 0 })),
    filetypes: rows(['file_type', 'filetype'], e => ({ name: nm(e), type: xVal(e, 'type') || 'explicit', allowed: xBool(xVal(e, 'allowed', 'is_allowed')), staging: xBool(xVal(e, 'perform_staging', 'in_staging')) })),
    headers: rows(['header'], e => ({ name: nm(e), type: xVal(e, 'type') || 'explicit', sigCheck: xBool(xVal(e, 'check_signatures')), mandatory: xBool(xVal(e, 'mandatory')) })),
    cookies: rows(['cookie'], e => ({ name: nm(e), type: xVal(e, 'type') || 'explicit', staging: xBool(xVal(e, 'perform_staging', 'in_staging')), enforcement: xVal(e, 'enforcement_type', 'enforcement_mode') || '', sigCheck: xBool(xVal(e, 'check_signatures')) })),
    methods: rows(['method'], e => xVal(e, 'name') || e.text.trim()).filter(Boolean),
    ips: rows(['ip_address_exception', 'whitelist_ip', 'ip'], e => ({ ip: xVal(e, 'ip_address', 'address') || '', mask: xVal(e, 'ip_mask', 'netmask', 'mask') || '', block: xVal(e, 'block_requests', 'policy_builder_trusted') || '', neverLog: xBool(xVal(e, 'never_log_requests', 'never_log')), ignoreAnomalies: xBool(xVal(e, 'ignore_anomalies')), ignoreIpReputation: xBool(xVal(e, 'ignore_ip_reputation')) })).filter(i => i.ip),
    trustXff: xBool(txt('trust_xff', 'trust_x_forwarded_for') || undefined), xffHeaders: [], dataGuard: xBool(txt('data_guard_enabled') || (first('data_guard') ? xVal(first('data_guard'), 'enabled') : undefined)),
    bruteForce: xAll(pol, 'brute_force').length + xAll(pol, 'brute_force_protection').length, loginPages: xAll(pol, 'login_page').length, serverTech: rows(['server_technology'], e => xVal(e, 'name') || e.text.trim()).filter(Boolean),
    responsePages: xAll(pol, 'response_page').length, botDefense: undefined, threatCampaigns: 0,
  };
}
function readPolicy(text) {
  const s = String(text || '').replace(/^\uFEFF/, '').trim();
  if (!s) return { empty: true };
  if (s[0] === '{' || s[0] === '[') {
    let j; try { j = JSON.parse(s); } catch (e) { return { error: 'This is not valid JSON: ' + e.message }; }
    if (Array.isArray(j)) j = j[0] || {};
    if (!j.policy && !j.enforcementMode && !j['blocking-settings'] && !j.name) return { error: 'This JSON does not look like a WAF policy (no "policy" object).' };
    return fromJson(j);
  }
  if (s[0] === '<') { try { return fromXml(parseXml(s)); } catch (e) { return { error: e.message }; } }
  return { error: 'Paste a WAF policy exported as JSON or XML.' };
}

/* ---------- 2. Hardening checks ---------- */
const ipMaskLen = m => { const p = String(m).split('.').map(Number); if (p.length !== 4 || p.some(x => !(x >= 0 && x <= 255))) return /^\d+$/.test(m) ? +m : 32; let n = 0; for (const x of p) for (let b = 7; b >= 0; b--) if (x >> b & 1) n++; else return n; return n; };
function checks(P) {
  const out = [], add = (sev, id, title, detail, fix, tab) => out.push({ sev, id, title, detail, fix: fix || '', tab: tab || 'ov' });
  const blocking = /^blocking$/i.test(P.mode), transparent = /^transparent$/i.test(P.mode);
  if (transparent) add('error', 'mode', 'The policy is in transparent mode', 'Violations are logged but nothing is blocked. Move to blocking once false positives are tuned.', 'Set enforcementMode to "blocking".');
  else if (!P.mode) add('info', '', 'The enforcement mode is not set in this file', `It comes from the template${P.template ? ` (${P.template})` : ''}. The BIG-IP Rapid Deployment template starts in transparent mode.`);
  if (P.sigStaging) add('warn', 'sigstaging', 'Signature staging is on', 'New and updated attack signatures only alarm until they leave staging, so a new attack can get through for days.', 'Turn off signature staging, or review staged signatures and enforce them.', 'sig');
  const staged = P.sigs.filter(s => s.staged), off = P.sigs.filter(s => s.enabled === false);
  if (staged.length) add('warn', '', `${plural(staged.length, 'signature is', 'signatures are')} in staging`, staged.slice(0, 8).map(s => s.id + (s.name ? ` (${s.name})` : '')).join(', ') + (staged.length > 8 ? ' and more' : '') + '.', 'Enforce them once you have checked for false positives.', 'sig');
  if (off.length) add('info', '', `${plural(off.length, 'signature is', 'signatures are')} turned off`, off.slice(0, 8).map(s => s.id + (s.name ? ` (${s.name})` : '')).join(', ') + (off.length > 8 ? ' and more' : '') + '. Turning a signature off for the whole policy is broad; an override on one URL or parameter is narrower.', '', 'sig');
  // Signature sets
  if (P.sets.length && !P.sets.some(s => s.block !== false)) add('error', 'setblock', 'No signature set blocks', `All ${plural(P.sets.length, 'signature set')} are set to alarm only, so attack signatures never block, even in blocking mode.`, 'Set block to true on the signature sets.', 'sig');
  else for (const s of P.sets.filter(s => s.block === false)) add('warn', 'setblock', `Signature set "${s.name}" does not block`, 'Matches are only logged.', 'Set block to true on this set.', 'sig');
  if (P.src === 'json' && !P.sets.length) add('info', '', 'No signature sets in this file', 'They come from the template.', '', 'sig');
  // Violations
  for (const name of KEY_VIOL) {
    const v = P.violations.find(x => x.name === name);
    if (v && v.block === false) add('warn', 'violblock', `${VIOL[name]} does not block`, `${name} is set to ${v.alarm ? 'alarm only' : 'off'}, so requests with it pass${transparent ? ' even after the policy moves to blocking mode' : ' even in blocking mode'}.`, `Set block to true for ${name}.`, 'vio');
  }
  const silent = P.violations.filter(v => v.alarm === false && v.block === false);
  if (silent.length) add('info', '', `${plural(silent.length, 'violation is', 'violations are')} fully off`, silent.map(v => v.name).slice(0, 10).join(', ') + (silent.length > 10 ? ' and more' : '') + '. They are neither logged nor blocked.', '', 'vio');
  const evOff = P.evasions.filter(e => e.enabled === false), prOff = P.protocols.filter(e => e.enabled === false);
  if (evOff.length) add('warn', '', `${plural(evOff.length, 'evasion technique check is', 'evasion technique checks are')} off`, evOff.map(e => e.name).join(', ') + '.', 'Turn them on unless the application needs them off.', 'vio');
  if (prOff.length > 3) add('info', '', `${prOff.length} HTTP protocol compliance checks are off`, prOff.map(e => e.name).slice(0, 8).join(', ') + (prOff.length > 8 ? ' and more' : '') + '.', '', 'vio');
  // Entities
  for (const [list, kind, tab] of [[P.urls, 'URL', 'ent'], [P.params, 'parameter', 'ent'], [P.filetypes, 'file type', 'ent'], [P.cookies, 'cookie', 'ent']]) {
    const w = list.filter(e => e.type === 'wildcard' && e.name === '*');
    for (const e of w) if (e.staging) add('warn', 'wildstaging', `The wildcard ${kind} "*" is in staging`, `Every ${kind} the policy does not list matches "*". While it is in staging, attack signatures on those ${kind}s only alarm.`, `Set performStaging to false on the wildcard ${kind}.`, tab);
    for (const e of list.filter(e => e.sigCheck === false)) add('warn', '', `Attack signatures are not checked on ${kind} "${e.name}"`, e.type === 'wildcard' ? `This covers every ${kind} matching "${e.name}".` : '', 'Turn the signature check back on, and use signature overrides for the specific false positives.', tab);
    const st = list.filter(e => e.staging && !(e.type === 'wildcard' && e.name === '*'));
    if (st.length > 5) add('info', '', `${st.length} ${kind}s are in staging`, st.slice(0, 6).map(e => e.name).join(', ') + ' and more.', '', tab);
  }
  const ft = P.filetypes.filter(f => f.allowed !== false && /^(exe|bat|cmd|com|sh|ps1|dll|msi|vbs|scr|jar|war|bak|old|config|ini|log|sql|swp)$/i.test(f.name));
  if (ft.length) add('warn', '', `Risky file types are allowed: ${ft.map(f => f.name).join(', ')}`, 'Requests for these extensions often probe for executables, backups or config files.', 'Disallow them unless the application serves them.', 'ent');
  const pw = P.params.filter(q => SENSITIVE.test(q.name) && q.sensitive !== true && q.type !== 'wildcard');
  if (pw.length) add('warn', 'sensitive', `${plural(pw.length, 'parameter looks', 'parameters look')} secret but ${pw.length === 1 ? 'is' : 'are'} not masked`, pw.map(q => q.name).join(', ') + '. Their values appear in plain text in the request log.', 'Mark them as sensitive parameters.', 'ent');
  const bad = P.methods.filter(m => /^(TRACE|TRACK|CONNECT|DEBUG)$/i.test(m));
  if (bad.length) add('warn', 'methods', `Risky methods are allowed: ${bad.join(', ')}`, 'TRACE and TRACK can reflect cookies back to a script (cross-site tracing); CONNECT and DEBUG are rarely needed by web applications.', 'Remove them from the allowed methods.', 'ent');
  // Exceptions and trust
  for (const x of P.ips) {
    const len = ipMaskLen(x.mask || '255.255.255.255');
    if (/never/i.test(x.block) && len <= 16) add(len === 0 ? 'error' : 'warn', '', `IP exception ${x.ip}/${len} is never blocked`, `Every request from ${len === 0 ? 'anywhere' : `this /${len} range`} skips blocking${x.neverLog ? ' and is not logged' : ''}. A compromised host or a spoofed address in it gets a free pass.`, 'Narrow the range to the exact scanners or monitoring hosts.', 'ent');
    else if (x.neverLog && len <= 24) add('info', '', `Requests from ${x.ip}/${len} are never logged`, 'Attacks from this range leave no trace.', '', 'ent');
  }
  if (P.trustXff) add(P.xffHeaders.length ? 'info' : 'warn', '', 'The policy trusts X-Forwarded-For', 'The WAF takes the client IP from the X-Forwarded-For header. That is right behind a trusted proxy or CDN, but if clients can reach the virtual server directly they can fake their address to dodge IP rules and exceptions.', 'Trust XFF only when every request comes through a proxy you control.');
  if (P.dataGuard === false) add('info', '', 'Data Guard is off', 'Credit card numbers, social security numbers and custom patterns in responses are not masked or blocked.');
  if (P.loginPages && !P.bruteForce) add('info', '', 'Login pages are defined but there is no brute force protection', '');
  if (/automatic/i.test(P.learning) && blocking) add('info', '', 'Automatic learning is on in blocking mode', 'The policy builder keeps adding entities and relaxing settings from live traffic, including attack traffic it judges trusted. Review its suggestions regularly.');
  if (!P.violations.length && P.src === 'json') add('info', '', 'No violation settings in this file', 'Alarm and block for each violation come from the template.', '', 'vio');
  const rank = { error: 0, warn: 1, info: 2 };
  return out.sort((a, b) => rank[a.sev] - rank[b.sev]);
}

/* ---------- 3. Hardened copy (JSON policies only) ---------- */
const FIXES = {
  mode: { label: 'Set enforcement mode to blocking', run: p => { p.enforcementMode = 'blocking'; } },
  sigstaging: { label: 'Turn off signature staging', run: p => { p['signature-settings'] = { ...(p['signature-settings'] || {}), signatureStaging: false }; } },
  setblock: { label: 'Make every signature set block', run: p => { for (const s of arr(p['signature-sets'])) s.block = true; } },
  violblock: { label: 'Block the key violations (signatures, evasion, protocol, threat campaigns, rating 4-5 and others)', run: p => {
    const bs = p['blocking-settings'] = p['blocking-settings'] || {}; bs.violations = arr(bs.violations);
    for (const n of KEY_VIOL) { const v = bs.violations.find(x => x.name === n); if (v) { if (v.block === false) { v.block = true; v.alarm = true; } } }
  } },
  wildstaging: { label: 'Take the "*" wildcard URL, parameter, file type and cookie out of staging', run: p => { for (const k of ['urls', 'parameters', 'filetypes', 'cookies']) for (const e of arr(p[k])) if (e.name === '*' && e.performStaging) e.performStaging = false; } },
  sensitive: { label: 'Mark password-like parameters as sensitive', run: p => { for (const q of arr(p.parameters)) if (SENSITIVE.test(q.name) && q.type !== 'wildcard') q.sensitiveParameter = true; } },
  methods: { label: 'Remove TRACE, TRACK, CONNECT and DEBUG from allowed methods', run: p => { if (Array.isArray(p.methods)) p.methods = p.methods.filter(m => !/^(TRACE|TRACK|CONNECT|DEBUG)$/i.test(typeof m === 'string' ? m : m.name)); } },
};
function harden(P, ids) {
  if (P.src !== 'json') return null;
  const j = JSON.parse(JSON.stringify(P.raw)), p = j.policy || j;
  for (const id of ids) if (FIXES[id]) FIXES[id].run(p);
  return j;
}
function report(P, F) {
  const sec = (s, h) => { const l = F.filter(f => f.sev === s); return l.length ? `\n## ${h} (${l.length})\n\n` + l.map(f => `- **${f.title}**${f.detail ? `\n  ${f.detail}` : ''}${f.fix ? `\n  Fix: ${f.fix}` : ''}`).join('\n') + '\n' : ''; };
  return `# WAF policy check: ${P.name}\n\nTemplate: ${P.template || 'not set'}. Enforcement: ${P.mode || 'from the template'}. ${plural(P.urls.length, 'URL')}, ${plural(P.params.length, 'parameter')}, ${plural(P.filetypes.length, 'file type')}, ${plural(P.sets.length, 'signature set')}, ${plural(P.violations.length, 'violation setting')}.\n${sec('error', 'Errors')}${sec('warn', 'Warnings')}${sec('info', 'Notes')}${F.length ? '' : '\nNo findings.\n'}`;
}

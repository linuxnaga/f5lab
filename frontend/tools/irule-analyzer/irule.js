/* ---------- 2. iRule analysis ----------
 * Reads iRules pasted on their own, or every ltm rule and gtm rule in a bigip.conf (with the LTM
 * model, which says which virtual servers use each rule and what profiles they have). Each rule
 * is scanned like Tcl: braces, brackets and quotes, "when EVENT { }" blocks, then line checks.
 */
const plural = (n, w, ws) => `${n} ${n === 1 ? w : ws || w + 's'}`;
const bare = n => String(n || '').replace(/^\/[^/]+\//, '');
// Event: [what it is, profile it needs, order in a connection (lower runs first)]
const EVENTS = {
  RULE_INIT: ['Runs once when the iRule is loaded or changed, not per connection. Set static:: variables here.', '', 0],
  FLOW_INIT: ['A new flow arrives, before the virtual server accepts it (AFM).', '', 5],
  CLIENT_ACCEPTED: ['The client connection is accepted (after the TCP handshake for TCP).', '', 10],
  CLIENTSSL_CLIENTHELLO: ['The client SSL Client Hello is read; SNI is available.', 'client-ssl', 15],
  CLIENTSSL_SERVERHELLO_SEND: ['BIG-IP is about to send its Server Hello to the client.', 'client-ssl', 16],
  CLIENTSSL_CLIENTCERT: ['The client sent a certificate.', 'client-ssl', 17],
  CLIENTSSL_HANDSHAKE: ['The client SSL handshake has finished.', 'client-ssl', 18],
  CLIENTSSL_DATA: ['Decrypted client data collected with SSL::collect.', 'client-ssl', 19],
  CLIENT_DATA: ['Client data collected with TCP::collect or UDP is available.', '', 20],
  HTTP_PROXY_CONNECT: ['An explicit proxy CONNECT request arrived.', 'http', 22],
  HTTP_PROXY_REQUEST: ['An explicit proxy request arrived.', 'http', 23],
  HTTP_REQUEST: ['The HTTP request headers are parsed. Most HTTP logic goes here.', 'http', 25],
  HTTP_CLASS_SELECTED: ['An HTTP class (or policy) was chosen for the request.', 'http', 26],
  ACCESS_SESSION_STARTED: ['A new APM session starts.', 'apm', 27],
  ACCESS_POLICY_AGENT_EVENT: ['An iRule Event item in the access policy runs.', 'apm', 28],
  ACCESS_POLICY_COMPLETED: ['The access policy has finished.', 'apm', 29],
  ACCESS_ACL_ALLOWED: ['An APM ACL allowed the request.', 'apm', 30],
  ACCESS_ACL_DENIED: ['An APM ACL denied the request.', 'apm', 30],
  ACCESS_PER_REQUEST_AGENT_EVENT: ['An iRule Event item in a per-request policy runs.', 'apm', 30],
  ACCESS_SESSION_CLOSED: ['An APM session ends.', 'apm', 95],
  ASM_REQUEST_DONE: ['ASM has finished checking the request.', 'asm', 31],
  ASM_REQUEST_VIOLATION: ['ASM found a violation in the request (older event).', 'asm', 31],
  ASM_REQUEST_BLOCKING: ['ASM is about to block the request.', 'asm', 32],
  ASM_RESPONSE_VIOLATION: ['ASM found a violation in the response.', 'asm', 62],
  BOTDEFENSE_REQUEST: ['Bot Defense is checking the request.', 'bot-defense', 31],
  BOTDEFENSE_ACTION: ['Bot Defense decided what to do with the request.', 'bot-defense', 32],
  IN_DOSL7_ATTACK: ['Layer 7 DoS protection detected an attack.', 'dos', 31],
  CACHE_REQUEST: ['The web acceleration cache can answer the request.', 'web-acceleration', 33],
  HTTP_REQUEST_DATA: ['Request body collected with HTTP::collect is available.', 'http', 35],
  LB_SELECTED: ['A pool member was chosen.', '', 40],
  LB_FAILED: ['No pool member could be chosen, or the connection to it failed.', '', 41],
  LB_QUEUED: ['The connection waits in a pool queue.', '', 41],
  PERSIST_DOWN: ['The persisted member is down.', '', 41],
  NAME_RESOLVED: ['A RESOLV::lookup or NAME::lookup finished.', '', 42],
  SERVER_INIT: ['BIG-IP is about to open the server-side connection.', '', 44],
  SERVER_CONNECTED: ['The server-side connection is open.', '', 45],
  SERVERSSL_CLIENTHELLO_SEND: ['BIG-IP is about to send its Client Hello to the server.', 'server-ssl', 46],
  SERVERSSL_SERVERHELLO: ['The server sent its Server Hello.', 'server-ssl', 47],
  SERVERSSL_SERVERCERT: ['The server sent its certificate.', 'server-ssl', 48],
  SERVERSSL_HANDSHAKE: ['The server SSL handshake has finished.', 'server-ssl', 49],
  HTTP_REQUEST_SEND: ['The request is about to go to the server (server side).', 'http', 50],
  HTTP_REQUEST_RELEASE: ['The request is released to the server after other features.', 'http', 51],
  SERVERSSL_DATA: ['Decrypted server data collected with SSL::collect.', 'server-ssl', 52],
  SERVER_DATA: ['Server data collected with TCP::collect is available.', '', 53],
  HTTP_RESPONSE_CONTINUE: ['The server sent 100 Continue.', 'http', 55],
  HTTP_RESPONSE: ['The HTTP response headers from the server are parsed.', 'http', 60],
  CACHE_RESPONSE: ['A response comes from the cache.', 'web-acceleration', 61],
  HTTP_RESPONSE_DATA: ['Response body collected with HTTP::collect is available.', 'http', 65],
  HTTP_RESPONSE_RELEASE: ['The response is released to the client.', 'http', 66],
  STREAM_MATCHED: ['The stream profile matched an expression.', 'stream', 67],
  HTTP_DISABLED: ['HTTP processing was turned off for the connection.', 'http', 68],
  HTTP_REJECT: ['The HTTP request was rejected as malformed.', 'http', 26],
  WS_REQUEST: ['A WebSocket upgrade request.', 'websocket', 70], WS_RESPONSE: ['The WebSocket upgrade response.', 'websocket', 71],
  WS_CLIENT_FRAME: ['A WebSocket frame from the client.', 'websocket', 72], WS_SERVER_FRAME: ['A WebSocket frame from the server.', 'websocket', 73],
  WS_CLIENT_DATA: ['WebSocket client data collected.', 'websocket', 74], WS_SERVER_DATA: ['WebSocket server data collected.', 'websocket', 75],
  DNS_REQUEST: ['A DNS query arrived.', 'dns', 25], DNS_RESPONSE: ['A DNS answer is about to go out.', 'dns', 60],
  SIP_REQUEST: ['A SIP request arrived.', 'sip', 25], SIP_RESPONSE: ['A SIP response arrived.', 'sip', 60],
  AUTH_RESULT: ['An auth profile finished.', '', 30], AUTH_ERROR: ['An auth profile failed with an error.', '', 30],
  SERVER_CLOSED: ['The server-side connection closed.', '', 90],
  CLIENT_CLOSED: ['The client connection closed. Clean up here; HTTP commands no longer work.', '', 99],
  GENERICMESSAGE_INGRESS: ['A generic message arrived.', '', 25], MR_INGRESS: ['A message routing message arrived.', '', 25], MR_EGRESS: ['A message routing message is leaving.', '', 60],
  CATEGORY_MATCHED: ['A URL category matched.', '', 31], XML_CONTENT_BASED_ROUTING: ['XML content-based routing matched.', 'xml', 36],
};
const COMMANDS = {
  'HTTP::host': 'The Host header', 'HTTP::uri': 'The request URI (path and query)', 'HTTP::path': 'The URI path, without the query', 'HTTP::query': 'The query string',
  'HTTP::method': 'The request method', 'HTTP::header': 'Read, insert, replace or remove headers', 'HTTP::cookie': 'Read or change cookies', 'HTTP::redirect': 'Answer with a 302 redirect',
  'HTTP::respond': 'Answer the request from BIG-IP', 'HTTP::collect': 'Hold the body until enough is read', 'HTTP::release': 'Release collected data', 'HTTP::payload': 'The collected body',
  'HTTP::status': 'The response status code', 'HTTP::version': 'The HTTP version', 'HTTP::close': 'Close the connection after this response', 'HTTP::disable': 'Stop HTTP processing',
  'HTTP::is_keepalive': 'Whether the connection is kept alive', 'HTTP::request': 'The raw request headers', 'HTTP::username': 'Basic auth user name', 'HTTP::password': 'Basic auth password',
  'IP::client_addr': 'The client IP address', 'IP::server_addr': 'The server IP address', 'IP::local_addr': 'The BIG-IP local address on this side', 'IP::remote_addr': 'The peer address on this side',
  'IP::addr': 'Compare addresses and subnets', 'IP::protocol': 'The IP protocol number', 'IP::ttl': 'The IP TTL', 'TCP::client_port': 'The client port', 'TCP::local_port': 'The local port',
  'TCP::collect': 'Hold TCP data until enough is read', 'TCP::release': 'Release collected TCP data', 'TCP::payload': 'The collected TCP data', 'TCP::respond': 'Send raw TCP data', 'TCP::close': 'Close the connection', 'TCP::option': 'Read TCP options',
  'UDP::payload': 'The UDP payload', 'SSL::sni': 'The SNI name the client sent', 'SSL::cipher': 'The negotiated cipher', 'SSL::cert': 'The peer certificate', 'SSL::verify_result': 'Certificate check result',
  'SSL::extensions': 'Client Hello extensions', 'SSL::collect': 'Hold decrypted data', 'SSL::release': 'Release decrypted data', 'SSL::disable': 'Turn SSL off for this connection', 'SSL::enable': 'Turn SSL on', 'SSL::profile': 'Switch the SSL profile', 'SSL::renegotiate': 'Ask for renegotiation',
  'X509::subject': 'Certificate subject', 'X509::issuer': 'Certificate issuer', 'X509::not_valid_after': 'Certificate expiry',
  'LB::server': 'The chosen pool member', 'LB::reselect': 'Choose another member', 'LB::detach': 'Detach from the current server', 'LB::status': 'Member status', 'LB::mode': 'Load balancing mode',
  pool: 'Send the request to a pool (or a pool member)', node: 'Send to a specific node', snat: 'Set the source address', snatpool: 'Use a SNAT pool', persist: 'Set or read persistence', virtual: 'Send to another virtual server',
  class: 'Look up data groups (class match, class lookup)', table: 'Shared session table across TMMs', session: 'Old session table command', log: 'Write to syslog', drop: 'Drop the packet or request', reject: 'Reset the connection', discard: 'Discard the packet',
  event: 'Turn events on or off', after: 'Run code later', return: 'Leave the current event', 'ACCESS::session': 'Read or write APM session variables', 'ACCESS::policy': 'Access policy result', 'ACCESS::disable': 'Turn APM off for this request',
  'ASM::disable': 'Turn ASM off for this request', 'ASM::enable': 'Turn ASM on', 'ASM::violation': 'Violation details', 'STREAM::expression': 'Set stream find and replace', 'STREAM::enable': 'Turn the stream profile on', 'STREAM::disable': 'Turn it off',
  'DNS::question': 'The DNS question', 'DNS::answer': 'The DNS answer section', 'DNS::rcode': 'The DNS response code', 'DNS::return': 'Send the DNS answer now',
  'RESOLV::lookup': 'DNS lookup from an iRule', 'CRYPTO::hash': 'Hash data', 'b64encode': 'Base64 encode', b64decode: 'Base64 decode', 'URI::decode': 'Decode %XX in a URI', 'URI::query': 'Read a query parameter', 'URI::path': 'Parts of a URI path',
  'COMPRESS::disable': 'Turn compression off', 'CACHE::disable': 'Turn caching off', 'ONECONNECT::reuse': 'Control OneConnect reuse', 'WS::frame': 'WebSocket frame data', 'SIP::method': 'The SIP method',
  matchclass: 'Old data group lookup (deprecated)', findclass: 'Old data group lookup (deprecated)', 'string tolower': 'Lower-case a string', 'string match': 'Glob match', regexp: 'Regular expression match', regsub: 'Regular expression replace',
  scan: 'Parse a string', split: 'Split into a list', switch: 'Branch on a value', expr: 'Arithmetic and comparisons', set: 'Set a variable', unset: 'Remove a variable', eval: 'Run a string as code', subst: 'Substitute inside a string', catch: 'Catch errors', foreach: 'Loop over a list', while: 'Loop',
};
const NEED_LABEL = { http: 'an HTTP profile', 'client-ssl': 'a client SSL profile', 'server-ssl': 'a server SSL profile', dns: 'a DNS profile', stream: 'a stream profile', websocket: 'a WebSocket profile', sip: 'a SIP profile', apm: 'an access profile (APM)', asm: 'a WAF (ASM) policy', 'bot-defense': 'a Bot Defense profile', dos: 'a DoS profile', 'web-acceleration': 'a web acceleration profile', xml: 'an XML profile' };
const NO_HTTP = /^(RULE_INIT|CLIENT_ACCEPTED|CLIENT_CLOSED|SERVER_CONNECTED|SERVER_CLOSED|CLIENTSSL_CLIENTHELLO|CLIENTSSL_HANDSHAKE|CLIENT_DATA|SERVER_DATA|FLOW_INIT|DNS_REQUEST|DNS_RESPONSE)$/;
const V9 = /(?<!::)\b(http_uri|http_host|http_header|http_method|http_cookie|use\s+pool|client_addr|server_addr|ip_protocol|tcp_content|http_content|findstr)\b/;

/* Tcl scan: where each "when" block is, and whether braces, brackets and quotes pair up. */
function scanRule(code) {
  const out = { events: [], problems: [], priority: null }, n = code.length;
  const lineOf = (() => { const starts = [0]; for (let i = 0; i < n; i++) if (code[i] === '\n') starts.push(i + 1); return pos => { let lo = 0, hi = starts.length - 1; while (lo < hi) { const m = (lo + hi + 1) >> 1; if (starts[m] <= pos) lo = m; else hi = m - 1; } return lo + 1; }; })();
  const prob = (sev, pos, title, detail) => out.problems.push({ sev, line: lineOf(pos), title, detail: detail || '' });
  // Find the matching close brace, honouring backslashes. Quotes do not hide braces inside a brace group in Tcl.
  const close = (i) => { let d = 1; for (; i < n; i++) { const c = code[i]; if (c === '\\') { i++; continue; } if (c === '{') d++; else if (c === '}' && --d === 0) return i; } return -1; };
  let p = 0;
  const ws = () => { while (p < n && /\s/.test(code[p])) p++; };
  while (p < n) {
    ws(); if (p >= n) break;
    if (code[p] === '#') { const e = code.indexOf('\n', p); const line = code.slice(p, e < 0 ? n : e); if ((line.match(/\{/g) || []).length !== (line.match(/\}/g) || []).length) prob('warn', p, 'Unbalanced brace in a comment', 'Tcl still counts braces inside comments at this level, so this can break the iRule.'); p = e < 0 ? n : e + 1; continue; }
    const m = /^when\s+([A-Za-z_][\w]*)((?:\s+(?:priority\s+\d+|timing\s+(?:on|off|enable|disable)))*)\s*\{/.exec(code.slice(p, p + 300));
    if (m) {
      const open = p + m[0].length, end = close(open);
      if (end < 0) { prob('error', p, `The ${m[1]} block is never closed`, 'A closing brace is missing; BIG-IP will not load the iRule.'); break; }
      const pr = /priority\s+(\d+)/.exec(m[2]);
      out.events.push({ ev: m[1], line: lineOf(p), endLine: lineOf(end), body: code.slice(open, end), bodyStart: open, priority: pr ? +pr[1] : null, timing: /timing\s+(on|enable)/.test(m[2]) });
      p = end + 1; continue;
    }
    const pm = /^priority\s+(\d+)/.exec(code.slice(p, p + 40));
    if (pm) { out.priority = +pm[1]; p += pm[0].length; continue; }
    if (code[p] === '}') { prob('error', p, 'Extra closing brace', 'There is a } with no matching {.'); p++; continue; }
    const e = code.indexOf('\n', p), word = code.slice(p, e < 0 ? n : e).trim();
    prob('error', p, 'Code outside a "when" block', `"${word.slice(0, 60)}" is at the top level. Only "when EVENT { }" blocks (and an optional "priority") belong there.`);
    if (code[p] === '{') { const c2 = close(p + 1); p = c2 < 0 ? n : c2 + 1; } else p = e < 0 ? n : e + 1;
  }
  // Brackets and quotes inside each block, line by line (a rough check that catches most typos).
  for (const b of out.events) {
    let depth = 0, inQ = false, qLine = 0;
    const lines = b.body.split('\n'), base = lineOf(b.bodyStart);
    lines.forEach((ln, k) => {
      if (/^\s*#/.test(ln)) return;
      for (let i = 0; i < ln.length; i++) {
        const c = ln[i];
        if (c === '\\') { i++; continue; }
        if (c === '"' && !inQ) { inQ = true; qLine = base + k; } else if (c === '"') inQ = false;
        else if (c === '[') depth++; else if (c === ']') depth--;
      }
      if (depth < 0) { out.problems.push({ sev: 'error', line: base + k, title: 'Extra ]', detail: 'A closing bracket has no opening bracket.' }); depth = 0; }
    });
    if (depth > 0) out.problems.push({ sev: 'error', line: b.line, title: `Unclosed [ in ${b.ev}`, detail: `${plural(depth, 'bracket is', 'brackets are')} never closed.` });
    if (inQ) out.problems.push({ sev: 'error', line: qLine, title: `Unclosed quote in ${b.ev}`, detail: 'A " is never closed.' });
  }
  return out;
}

/* Line checks inside the event blocks. ctx gives the bigip.conf side when there is one. */
function lintRule(code, ctx = {}) {
  const S = scanRule(code), F = [...S.problems], add = (sev, line, title, detail, fix) => F.push({ sev, line, title, detail: detail || '', fix: fix || '' });
  const used = new Map(), needs = new Set(), lineOf = (b, k) => b.line + k;
  const seen = new Map();
  if (!S.events.length && !S.problems.length) add('error', 1, 'No events', 'An iRule does nothing unless its code is inside "when EVENT { }".');
  for (const b of S.events) {
    const E = EVENTS[b.ev];
    if (!E) add('warn', b.line, `${b.ev} is not an event this page knows`, 'Check the spelling. BIG-IP refuses an iRule with an unknown event.');
    else if (E[1]) needs.add(E[1]);
    const key = b.ev + '|' + (b.priority === null ? 500 : b.priority);
    if (seen.has(key)) add('info', b.line, `${b.ev} appears twice with the same priority`, `Both blocks run, in the order they are written (first at line ${seen.get(key)}).`); else seen.set(key, b.line);
    const lines = b.body.split('\n');
    const code2 = lines.map(l => /^\s*#/.test(l) ? '' : l.replace(/(^|;)\s*#.*$/, '$1'));
    const all = code2.join('\n');
    code2.forEach((ln, k) => {
      const L = lineOf(b, k);
      for (const x of ln.matchAll(/\b([A-Z0-9]+::[a-z_0-9]+)\b|\[\s*([a-z_]+)\b|(?:^|;|\{)\s*([a-z_]+)\b/g)) { const c = x[1] || x[2] || x[3]; if (c && (COMMANDS[c] || x[1])) used.set(c, (used.get(c) || 0) + 1); }
      if (/\bHTTP::/.test(ln)) needs.add('http'); if (/\bSSL::(sni|cert|cipher|verify_result|extensions|renegotiate|collect)\b/.test(ln) && /^CLIENT|^HTTP/.test(b.ev)) needs.add('client-ssl');
      if (/\bDNS::/.test(ln)) needs.add('dns'); if (/\bSTREAM::/.test(ln)) needs.add('stream'); if (/\bACCESS::/.test(ln)) needs.add('apm'); if (/\bASM::/.test(ln)) needs.add('asm'); if (/\bWS::/.test(ln)) needs.add('websocket');
      if (NO_HTTP.test(b.ev) && /\bHTTP::(uri|host|path|query|header|cookie|method|redirect|respond|collect|payload|version|request|username|password)\b/.test(ln) && !/\bHTTP::disable\b/.test(ln))
        add('error', L, `HTTP command in ${b.ev}`, `At ${b.ev} no HTTP request has been parsed, so this fails with a Tcl error and the connection is reset.`, 'Move it into HTTP_REQUEST (or HTTP_RESPONSE).');
      if (b.ev === 'HTTP_RESPONSE' && /\bHTTP::(uri|path|query|host)\b(?!\s+[^\]\s])/.test(ln) && !/\bset\b/.test(ln.split('HTTP::')[0]))
        add('warn', L, 'Request details read in HTTP_RESPONSE', 'HTTP::uri, path, query and host describe the request and are not reliable in HTTP_RESPONSE (OneConnect and pipelining change them).', 'Save them in a variable in HTTP_REQUEST and read the variable here.');
      if (/(\bset\s+|\$\{?|\b(?:incr|append|lappend|unset|array\s+set|info\s+exists)\s+)::(?!\s)/.test(ln))
        add('warn', L, 'Global variable', 'Using a :: global variable turns off CMP, so every connection to the virtual server runs on one CPU core.', 'Use static:: for read-only values, or the table command for shared counters.');
      if (b.ev !== 'RULE_INIT' && /\b(?:set|incr|append|lappend|unset)\s+static::/.test(ln))
        add('warn', L, `static:: variable changed in ${b.ev}`, 'Each TMM has its own copy of static variables, so changes made per connection are not shared and can race.', 'Set static:: variables only in RULE_INIT; use table for values that change.');
      if (b.ev === 'RULE_INIT' && /(^|[\s;{])set\s+(?!static::|::)[A-Za-z_]/.test(ln))
        add('info', L, 'Plain variable in RULE_INIT', 'Variables set in RULE_INIT are lost before any connection runs, unless they are static::.', 'Use set static::name value.');
      if (/(?:^|[\s;{[])(?:if|elseif|while|expr)\s+[^{\s]/.test(ln.replace(/"(?:\\.|[^"\\])*"/g, '""')))
        add('warn', L, 'Expression without braces', 'Without braces Tcl substitutes twice: it is slower, and a value from the request (a header, the URI) can run as code.', 'Wrap the expression in braces, for example if { $x > 1 } or expr { $a + $b }.');
      if (/\b(eval|subst|uplevel)\b/.test(ln))
        add('warn', L, `${/\beval\b/.test(ln) ? 'eval' : /\bsubst\b/.test(ln) ? 'subst' : 'uplevel'} runs a string as code`, 'If any part of the string comes from the client, the client can run commands on BIG-IP.', 'Build the command with list, or avoid it.');
      if (V9.test(ln)) add('warn', L, `Old v9 syntax: ${V9.exec(ln)[1].replace(/\s+/g, ' ')}`, 'This BIG-IP 9.x syntax is deprecated and may not work on current versions.', 'Use the namespaced commands, such as HTTP::uri and IP::client_addr.');
      if (/\b(matchclass|findclass)\b/.test(ln)) add('info', L, `${/matchclass/.test(ln) ? 'matchclass' : 'findclass'} is deprecated`, '', 'Use class match or class lookup.');
      if (/^\s*(?:regexp|regsub)\b|\[\s*(?:regexp|regsub)\b|switch\s+-regexp\b/.test(ln) && /^(HTTP_REQUEST|HTTP_RESPONSE|CLIENT_ACCEPTED|DNS_REQUEST)$/.test(b.ev))
        add('info', L, `Regular expression in ${b.ev}`, 'Regular expressions are slow when they run on every request.', 'starts_with, ends_with, contains, string match or class match are much faster when they fit.');
      const prev = code2.slice(0, k).filter(x => x.trim()).pop() || '', guarded = /debug/i.test(ln) || /\bif\b[^\n]*debug/i.test(prev);
      if (/(?:^|[\s;{[])log\s/.test(ln) && /^(HTTP_REQUEST|HTTP_RESPONSE|CLIENT_ACCEPTED|LB_SELECTED|DNS_REQUEST)$/.test(b.ev) && !guarded)
        add('info', L, `Logging on every ${b.ev}`, 'Logging each request fills /var/log/ltm and costs CPU under load.', 'Guard it with a debug switch, for example if { $static::debug } { log ... }.');
      if (/\btable\s+(?:set|add)\b.*\bindef\b/.test(ln)) add('info', L, 'Table entry that never expires', 'Entries with indef timeout stay in memory until deleted.', 'Give entries a timeout, or delete them when done.');
    });
    // Block-level checks
    const resp = (all.match(/\bHTTP::(redirect|respond)\b/g) || []).length;
    if (resp > 1 && !/\breturn\b|\bevent\s+(?:\S+\s+)?disable\b/.test(all)) add('warn', b.line, `${b.ev} can answer twice`, `It has ${resp} HTTP::redirect or HTTP::respond commands and no return. If two run for one request, BIG-IP logs "Can't call after responding" and resets the connection.`, 'Add return after each response, or use if / elseif.');
    for (const k of ['TCP', 'HTTP', 'SSL']) if (new RegExp(`\\b${k}::collect\\b`).test(all) && !new RegExp(`\\b${k}::release\\b`).test(code)) add('warn', b.line, `${k}::collect without ${k}::release`, 'The connection stalls until it times out.', `Call ${k}::release when the data has been handled.`);
    if (/\bHTTP::payload\b/.test(all) && !/\bHTTP::collect\b/.test(code)) add('warn', b.line, 'HTTP::payload without HTTP::collect', 'Without collect the payload is empty or partial.', 'Call HTTP::collect in HTTP_REQUEST or HTTP_RESPONSE first.');
    for (const c of ['HTTP::uri', 'HTTP::host', 'HTTP::path', 'IP::client_addr', 'HTTP::header']) { const n = (all.match(new RegExp(`\\[\\s*(?:string tolower \\[)?\\s*${c.replace('::', '::')}\\b`, 'g')) || []).length; if (n >= 4) add('info', b.line, `${c} is called ${n} times in ${b.ev}`, 'Each call does the work again.', `Store it once: set uri [string tolower [${c}]] and use $uri.`); }
    if (b.ev === 'CLIENT_DATA' && !/\bTCP::collect\b|\bUDP::/.test(code)) add('warn', b.line, 'CLIENT_DATA without TCP::collect', 'For TCP, CLIENT_DATA only fires after TCP::collect.', 'Call TCP::collect in CLIENT_ACCEPTED.');
    if (b.ev === 'SERVER_DATA' && !/\bTCP::collect\b/.test(code)) add('warn', b.line, 'SERVER_DATA without TCP::collect', 'SERVER_DATA only fires after TCP::collect on the server side.', 'Call TCP::collect in SERVER_CONNECTED.');
    if (b.timing) add('info', b.line, `Timing is on for ${b.ev}`, 'iRule timing adds a little overhead; turn it off when you are done measuring.');
  }
  // bigip.conf side: what the virtual servers that use it are missing
  if (ctx.vss) for (const v of ctx.vss) {
    const T = v.types, have = t => t === 'apm' ? v.profiles.some(p => /access|apm/i.test(p.name) || p.type === 'access') : t === 'asm' ? true : t === 'bot-defense' || t === 'dos' ? true : T.has(t) || (t === 'http' && T.has('fasthttp'));
    for (const t of needs) if (!have(t)) add('error', 1, `Virtual server ${bare(v.name)} has no ${NEED_LABEL[t] ? NEED_LABEL[t].replace(/^an? /, '') : t}`, `This iRule uses ${t} events or commands, so it needs ${NEED_LABEL[t] || t} on every virtual server that uses it. BIG-IP refuses to attach it otherwise.`, `Add ${NEED_LABEL[t] || 'the profile'} to ${bare(v.name)}, or remove the iRule from it.`);
  }
  for (const p of ctx.missingPools || []) add('error', 1, `Pool ${bare(p)} does not exist`, 'BIG-IP refuses an iRule that names a missing pool.', 'Create the pool, or fix the name.');
  for (const d of ctx.missingDgs || []) add('error', 1, `Data group ${bare(d)} does not exist`, 'The class command fails at run time and the connection is reset.', 'Create the data group, or fix the name.');
  if (ctx.unused) add('info', 1, 'No virtual server uses this iRule', 'It may be attached in another partition, from a policy, or not used at all.');
  const rank = { error: 0, warn: 1, info: 2 };
  F.sort((a, b) => rank[a.sev] - rank[b.sev] || a.line - b.line);
  return { scan: S, findings: F, used: [...used].sort((a, b) => b[1] - a[1]), needs: [...needs] };
}

/* Whole input: iRules from a config, or one pasted iRule. */
function readRules(text, opts = {}) {
  const s = String(text || '').replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n');
  if (!s.trim()) return { mode: 'empty', rules: [] };
  if (/^(ltm|gtm) rule\s/m.test(s)) {
    const { objects, warnings } = parseConfig(s);
    const M = /^ltm /m.test(s) ? LTM.buildModel(s, opts) : null;
    const rules = objects.filter(o => o.kind === 'ltm rule' || o.kind === 'gtm rule').map(o => {
      const id = 'rule:' + canon(o.name), mr = M && o.kind === 'ltm rule' ? M.rules.get(id) : null;
      const vss = mr ? (M.up.get(id) || []).filter(e => e.kind === 'rule').map(e => M.vss.get(e.from)).filter(Boolean) : null;
      const ctx = mr ? { vss, missingPools: mr.an.pools.filter(p => (M.pools.get('pool:' + p) || {}).ghost), missingDgs: mr.an.dgs.filter(d => !M.dgroups.has('dg:' + d) && !/\/(private_net|images|aol)$/.test(d) && !/\/sys_/.test(d)), unused: !vss.length } : {};
      const raw = o.raw || '', r = lintRule(raw, ctx);
      return { name: canon(o.name), kind: o.kind, raw, offset: o.line, obj: o, users: vss ? vss.map(v => v.name) : null, pools: mr ? mr.an.pools : [], dgs: mr ? mr.an.dgs : [], ...r };
    });
    return { mode: 'config', rules, warnings, model: M, text: s };
  }
  const r = lintRule(s);
  return { mode: 'pasted', rules: [{ name: opts.name || 'Pasted iRule', kind: 'pasted', raw: s, offset: 0, users: null, pools: [], dgs: [], ...r }], warnings: [], text: s };
}
function report(R) {
  const sev = { error: 'Error', warn: 'Warning', info: 'Note' };
  return `# iRule check\n\n${plural(R.rules.length, 'iRule')}, ${R.rules.reduce((a, r) => a + r.findings.filter(f => f.sev === 'error').length, 0)} errors, ${R.rules.reduce((a, r) => a + r.findings.filter(f => f.sev === 'warn').length, 0)} warnings.\n` +
    R.rules.map(r => `\n## ${bare(r.name)}\n\nEvents: ${r.scan.events.map(e => e.ev + (e.priority !== null ? ` (priority ${e.priority})` : '')).join(', ') || 'none'}.${r.users ? ` Used by: ${r.users.map(bare).join(', ') || 'nothing'}.` : ''}${r.needs.length ? ` Needs: ${r.needs.map(n => NEED_LABEL[n] || n).join(', ')}.` : ''}\n\n` + (r.findings.length ? r.findings.map(f => `- **${sev[f.sev]}** (line ${f.line + r.offset}): ${f.title}${f.detail ? `\n  ${f.detail}` : ''}${f.fix ? `\n  Fix: ${f.fix}` : ''}`).join('\n') : 'No findings.') + '\n').join('');
}

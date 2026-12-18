/* ---------- Why this matters ----------
 * Short explanations for findings, for engineers who are newer to BIG-IP: what goes wrong for
 * users, and the concept behind it. Matched on the finding's title, first match wins. A finding
 * without an entry shows nothing extra.
 */
const EXPLAIN = [
  // Health monitors
  [/timeout \(\d+s\) is not longer than interval|allows fewer than 3 probes/, 'Health monitors', 'A monitor probes every interval and marks a member down when no probe succeeds within the timeout. With a timeout close to the interval, one slow or lost probe is enough to take a healthy server out of the pool, so members flap and users see resets. The usual rule is timeout = 3 × interval + 1: three probes must fail before BIG-IP gives up on a member.'],
  [/send string does not end with a blank line/, 'Health monitors', 'An HTTP request ends with an empty line (\\r\\n\\r\\n). Without it the server keeps waiting for more headers and never answers, so the probe times out and BIG-IP marks a working server down. The application is fine; the monitor is asking the question wrong.'],
  [/sends HTTP\/1\.1 without a Host header/, 'Health monitors', 'HTTP/1.1 requires a Host header. Many servers answer a request without one with 400 Bad Request, which does not match the receive string, so the member is marked down even though real users get pages.'],
  [/has no receive string/, 'Health monitors', 'Without a receive string the monitor only checks that the server answered something, so an error page (500, maintenance page) still counts as healthy and BIG-IP keeps sending users to it.'],
  [/relies on node monitors only|members? (has|have) no health monitor/, 'Health monitors', 'A node monitor checks the server (often with ICMP); a pool monitor checks the service on its port. A server can answer pings while the application on port 80 or 443 is down, and BIG-IP keeps sending users to it.'],
  [/is a reverse monitor/, 'Health monitors', 'A reverse monitor marks the member down when the receive string matches. It is meant for "maintenance" pages; used by mistake it takes healthy members out of service.'],
  // Pools and load balancing
  [/priority groups, but priority group activation is off/, 'Priority groups', 'Priority groups only work when min-active-members is above 0. With it at 0, BIG-IP sends traffic to every available member, including the standby group meant for failures only, such as a DR site.'],
  [/priority group activation on, but every member is in the same group/, 'Priority groups', 'Priority group activation chooses between groups; with one group it does nothing, and the setting suggests a design that is not in place.'],
  [/has no pool$|the pool has no members|uses pool \S+, which does not exist|has no members/, 'Pools', 'A virtual server hands each connection to a member of its pool. With no pool, or an empty one, BIG-IP has nowhere to send traffic and resets the connection, unless an iRule or policy picks a pool.'],
  [/\d+ of \d+ members? down$|is (offline|unknown)$/, 'Availability', 'This comes from the live state: what BIG-IP itself reported when the tmsh show output was taken. A member is down when its monitor fails; a virtual server goes offline when its pool has no member left.'],
  // Virtual servers and profiles
  [/parses HTTP on port 443 without a client SSL profile/, 'SSL offload', 'An HTTP profile reads the request, but on port 443 the client sends TLS. Without a client SSL profile to end TLS first, BIG-IP tries to read encrypted bytes as HTTP, and the connection fails. Add a client SSL profile, or remove the HTTP profile to pass TLS through.'],
  [/sends TLS from clients to port 80|encrypts traffic to members on port 80|decrypts TLS but sends plain text to port 443/, 'SSL offload', 'BIG-IP can end TLS from clients (client SSL profile) and start new TLS to the servers (server SSL profile). If only one side is set, the server receives the wrong kind of traffic for its port and the handshake or request fails.'],
  [/listens on (TCP|UDP) but has a (UDP|TCP) profile|has HTTP or SSL profiles with UDP|HTTP profile on a FastL4/, 'Profiles', 'Profiles must match the protocol: HTTP and SSL need a TCP profile, and a FastL4 virtual server is handled in hardware without reading HTTP. BIG-IP refuses or ignores profiles that do not fit.'],
  [/uses cookie persistence without an HTTP profile/, 'Persistence', 'Cookie persistence inserts or reads an HTTP cookie, which needs the HTTP profile to parse the traffic. Without it BIG-IP cannot keep a user on the same server.'],
  [/listen on the same address|both listen on/, 'Virtual servers', 'BIG-IP picks one virtual server per destination address, port and protocol. Two on the same address and port cannot both exist; the configuration fails to load or one of them never sees traffic.'],
  [/listens for every address on every VLAN/, 'Virtual servers', 'A 0.0.0.0/0 virtual server on all VLANs catches traffic from every network, including traffic that should never be forwarded, such as from outside to inside. Limit it to the VLANs it is meant for.'],
  [/does not translate the destination address/, 'Address translation', 'With address translation off, BIG-IP forwards the packet to the member with the virtual server\'s address still as destination. That is right for routing and transparent designs, and wrong for normal load balancing.'],
  [/SNAT automap on VLAN \S+ has no floating self IP|uses a self IP of this unit only/, 'SNAT and failover', 'SNAT automap uses a self IP as the source address towards the servers. If it is not floating, it stays on the unit after a failover, so the new active unit uses a different address and replies to the old one are lost until connections restart.'],
  [/, and there is no SNAT$/, 'Return traffic', 'Without SNAT the server sees the client\'s own address and replies to it directly. Those replies must come back through BIG-IP; if they take another way (the server\'s default gateway is a router, or the client is on the server\'s own network), the client gets an answer from an address it never connected to and drops it.'],
  // SSL and certificates
  [/expired|expires in \d+ day/, 'Certificates', 'Browsers and clients refuse an expired certificate, so users get a security error instead of the site. Renewing takes time (ordering, approval, installing on BIG-IP and every place that uses it), so start well before the date.'],
  [/-bit RSA key/, 'Certificates', 'RSA keys under 2048 bits can be broken with current computing power, and browsers no longer accept them.'],
  [/allows weak ciphers/, 'Ciphers', 'RC4, 3DES, EXPORT, NULL and MD5 ciphers have known attacks that let someone read or change traffic. Current clients do not need them, and security scans and PCI DSS fail on them.'],
  [/accepts TLS 1\.0|still accepts TLS 1\.0|allows SSLv3/, 'TLS versions', 'SSLv3, TLS 1.0 and TLS 1.1 are deprecated: they have known weaknesses (POODLE, BEAST) and PCI DSS no longer allows them. Clients from the last decade all speak TLS 1.2 or 1.3.'],
  [/uses the built-in default\.crt|is self-signed/, 'Certificates', 'default.crt is a self-signed certificate made when BIG-IP was installed. Clients cannot verify it, so users see warnings, and some clients refuse to connect.'],
  [/SNI default|has no server name/, 'SNI', 'With several client SSL profiles on one virtual server, BIG-IP picks a certificate by the server name the client sends (SNI). Exactly one profile must be the default, used for clients that send no name.'],
  // Network
  [/Subnets? .*overlap/, 'Routing', 'BIG-IP decides which VLAN leads to an address by its subnets. When two VLANs claim the same addresses, traffic for them may leave on the wrong VLAN and never arrive.'],
  [/gateway \S+ is not on any self IP subnet/, 'Routing', 'A route\'s gateway must be on a network BIG-IP is directly connected to; otherwise BIG-IP cannot reach the gateway and the route does nothing.'],
  [/has no floating self IP/, 'HA and floating addresses', 'Floating self IPs move to the active unit on failover. Servers and routers that use BIG-IP as their gateway must point at a floating address, or their traffic goes to the standby after a failover.'],
  [/allows every service|allows the default services on an outside VLAN|port lockdown/, 'Port lockdown', 'Port lockdown (allow-service) decides which BIG-IP services answer on a self IP: SSH, the web interface, config sync. On networks users can reach, only virtual servers should answer, so set it to none there.'],
  [/untagged in VLANs|both use tag|member of trunk/, 'VLANs and interfaces', 'An interface or trunk can carry one untagged VLAN and any number of tagged ones, each tag once. Breaking this makes BIG-IP refuse the config or put traffic on the wrong network.'],
  // Firewall
  [/never matches$|is redundant$/, 'Firewall rule order', 'AFM checks rules top down and stops at the first match. A rule below a broader one that takes the same traffic never runs: a block placed under an allow does not block.'],
  [/allows all traffic/, 'Firewall policy', 'An accept-all rule turns the firewall into "allow by default": anything not explicitly blocked above it gets through.'],
  [/opens .* to any source/, 'Firewall policy', 'Management and database ports reachable from anywhere are a common way in for attackers. Allow them only from admin or application networks.'],
  [/blocks without logging/, 'Firewall logging', 'Without logging, blocked traffic leaves no trace: when users report a problem there is no record of what the firewall stopped.'],
  // iRules
  [/HTTP command in|uses HTTP commands in/, 'iRule events', 'iRules run code at events. Before HTTP_REQUEST, no HTTP request has been read yet, so HTTP:: commands fail with a Tcl error and BIG-IP resets the connection.'],
  [/Global variable|uses global variables/, 'iRules and CMP', 'BIG-IP spreads connections over all CPU cores (CMP). A :: global variable cannot be shared that way, so BIG-IP runs every connection to that virtual server on one core.'],
  [/can answer twice/, 'iRules', 'Two HTTP::respond or HTTP::redirect for one request make BIG-IP log a Tcl error and reset the connection. Add return after the first answer.'],
  [/Old v9 syntax|matchclass|findclass/, 'iRules', 'These commands are from BIG-IP v9 and have been deprecated for years. They may be removed in any release, and the iRule then fails to load. Use the namespaced commands (HTTP::uri, class match).'],
  // HA
  [/blocks config sync|blocks network failover/, 'HA', 'Config sync uses TCP 4353 and network failover UDP 1026 between the units\' self IPs. Port lockdown "none" on those self IPs stops both: the units drift apart and may both go active.'],
  [/Both units use \S+ as a local self IP|Both units have management address/, 'HA', 'Each unit needs its own local addresses. Two units with the same one fight over it with ARP, and traffic goes to either unit at random.'],
  [/configuration differs|is only on/, 'HA', 'After a failover the other unit serves its own copy of the config. Objects missing or different there mean the service behaves differently, or fails, as soon as it takes over.'],
  // Upgrades and AS3
  [/could not be read|does not exist|is not in the declaration/, 'Config loading', 'BIG-IP loads the whole config at once and stops at the first error. One reference to a missing object, or one unreadable line, can keep every service from coming up after a reboot or upgrade.'],
  [/Service_HTTPS needs serverTLS/, 'AS3', 'Service_HTTPS ends the client\'s TLS on BIG-IP, so it needs a TLS_Server (a client SSL profile) with a certificate. To pass TLS through to the servers instead, use Service_TCP.'],
  [/License service check date/, 'Upgrades', 'Each BIG-IP version has a license check date. When the license\'s service check date is older, the upgraded system does not load its config until the license is reactivated, so the box comes up without services.'],
];
function explainFor(title) { const t = String(title || ''); for (const [re, topic, text] of EXPLAIN) if (re.test(t)) return { topic, text }; return null; }
function explainHtml(title) {
  const x = explainFor(title); if (!x) return '';
  const e = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  return `<details class="why"><summary>Why this matters: ${e(x.topic)}</summary><p>${e(x.text)}</p></details>`;
}
(() => { if (typeof document === 'undefined') return; const st = document.createElement('style'); st.textContent = '.why{margin:4px 0 0;font-size:13px}.why summary{cursor:pointer;color:var(--info,#7aa7ff);width:fit-content}.why p{margin:4px 0 0;color:var(--ink,#ddd);max-width:75ch}'; document.head.append(st); })();
